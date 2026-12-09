#!/usr/bin/env bash
# Pack each rule lane as a signed tar.gz and publish it to samma.io.
#
# Contract (samma-io/app docs/siem-exchange.md, "Publish a ruleset"):
#   POST $SAMMA_URL/api/v1/siem/releases
#   Authorization: Bearer $SIEM_PUBLISH_TOKEN
#   Content-Type: application/gzip
#   X-Samma-Lane, X-Samma-Version, X-Samma-Rule-Count, X-Samma-Signature, X-Samma-Summary
#   body: tar.gz of rules/<lane>/, at most 5 MB
# The signature is raw Ed25519 (base64) over the exact bytes of the body.
#
# Usage:
#   VERSION=2026.12.08-1 DRY_RUN=1 hack/publish-rules.sh     # build and report, nothing leaves the machine
#   VERSION=... SAMMA_URL=... SIEM_PUBLISH_TOKEN=... RULES_SIGNING_KEY="$(cat rules.pem)" hack/publish-rules.sh
#
# Environment:
#   VERSION             required. ^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$, immutable on the server.
#   LANES               optional, space separated. Default: every rules/<lane>/ that has a sigma-config.yml.
#   SINCE               optional git ref of the previous release. Lanes with no change under
#                       rules/<lane>/ since then are skipped. Unset = publish every lane.
#   DRY_RUN=1           build the bundles and print what would be sent. No key, token or network needed.
#   SAMMA_URL           base URL of samma.io. https only (http only for localhost, for tests).
#   SIEM_PUBLISH_TOKEN  bearer token. Never printed.
#   RULES_SIGNING_KEY   Ed25519 private key, PEM text. Or RULES_SIGNING_KEY_FILE=<path>. Never printed.
#   OUT_DIR             where bundles are written. Default: a temp dir that is removed on exit.
#
# Idempotent: a 409 (version already published for that lane) is reported and counts as success,
# so re-running a failed release publishes only what is missing.
set -euo pipefail
set +x # a key or token must never reach a trace

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

die() { echo "publish-rules: $*" >&2; exit 1; }
note() { echo "publish-rules: $*"; }

VERSION=${VERSION:-}
[[ $VERSION =~ ^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$ ]] || die "VERSION must match ^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}\$ (got '${VERSION}')"
DRY_RUN=${DRY_RUN:-0}
MAX_BYTES=$((5 * 1024 * 1024))

TMP=$(mktemp -d)
umask 077
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT
OUT_DIR=${OUT_DIR:-$TMP/out}
mkdir -p "$OUT_DIR"

if [ "$DRY_RUN" != 1 ]; then
  SAMMA_URL=${SAMMA_URL:-}
  [ -n "$SAMMA_URL" ] || die "SAMMA_URL is required (or DRY_RUN=1)"
  case "$SAMMA_URL" in
    https://*) ;;
    http://127.0.0.1*|http://localhost*) ;;
    *) die "SAMMA_URL must be https (http only for localhost)" ;;
  esac
  [ -n "${SIEM_PUBLISH_TOKEN:-}" ] || die "SIEM_PUBLISH_TOKEN is required (or DRY_RUN=1)"
  KEY=$TMP/rules.pem
  if [ -n "${RULES_SIGNING_KEY_FILE:-}" ]; then
    [ -r "$RULES_SIGNING_KEY_FILE" ] || die "RULES_SIGNING_KEY_FILE is not readable"
    cp "$RULES_SIGNING_KEY_FILE" "$KEY"
  elif [ -n "${RULES_SIGNING_KEY:-}" ]; then
    printf '%s\n' "$RULES_SIGNING_KEY" > "$KEY"
  else
    die "RULES_SIGNING_KEY or RULES_SIGNING_KEY_FILE is required (or DRY_RUN=1)"
  fi
  openssl pkey -in "$KEY" -pubout -out "$TMP/rules.pub" 2> /dev/null || die "the signing key is not a readable private key"
  [ "$(openssl pkey -in "$KEY" -noout -text 2> /dev/null | head -1)" = "ED25519 Private-Key:" ] || die "the signing key is not Ed25519"
  # The token goes in a header file so it never appears in a process list.
  printf 'Authorization: Bearer %s\n' "$SIEM_PUBLISH_TOKEN" > "$TMP/auth.hdr"
fi

# Lanes: every directory under rules/ that carries a sigma-config.yml. rules/examples has none.
if [ -n "${LANES:-}" ]; then
  read -r -a lanes <<< "$LANES"
else
  lanes=()
  for d in rules/*/; do
    [ -f "${d}sigma-config.yml" ] && lanes+=("$(basename "$d")")
  done
fi
[ "${#lanes[@]}" -gt 0 ] || die "no lanes found"

SINCE=${SINCE:-}
if [ -n "$SINCE" ]; then
  git rev-parse --verify --quiet "$SINCE^{commit}" > /dev/null || die "SINCE '$SINCE' is not a commit"
fi

# Rule files are *.yml except the lane config and the test files.
rule_files() { (cd "rules/$1" && find . -type f -name '*.yml' ! -name 'sigma-config.yml' ! -name '*.tests.yml' | sed 's|^\./||' | LC_ALL=C sort); }

summary_for() { # lane
  local lane=$1 n out=""
  if [ -z "$SINCE" ]; then
    n=$(rule_files "$lane" | wc -l | tr -d ' ')
    printf 'initial publish: %s rules' "$n"
    return
  fi
  while IFS=$'\t' read -r st path; do
    case "$path" in */sigma-config.yml|*.tests.yml) continue ;; esac
    name=$(basename "$path" .yml)
    case "$st" in
      A) out+="+$name, " ;;
      D) out+="-$name, " ;;
      M) out+="~$name, " ;;
    esac
  done < <(git diff --name-status "$SINCE" HEAD -- "rules/$lane" | tr -d '\r')
  out=${out%, }
  [ -n "$out" ] || out="config or tests only"
  printf '%s' "${out:0:300}"
}

published=0 skipped=0 present=0
for lane in "${lanes[@]}"; do
  [[ $lane =~ ^[a-z][a-z0-9-]{0,31}$ ]] || die "lane name '$lane' does not match ^[a-z][a-z0-9-]{0,31}\$"
  [ -d "rules/$lane" ] || die "no such lane: rules/$lane"
  if [ -n "$SINCE" ] && git diff --quiet "$SINCE" HEAD -- "rules/$lane"; then
    note "$lane: unchanged since $SINCE, skipped"
    skipped=$((skipped + 1))
    continue
  fi
  count=$(rule_files "$lane" | wc -l | tr -d ' ')
  if [ "$count" -eq 0 ]; then
    note "$lane: no rules, skipped"
    skipped=$((skipped + 1))
    continue
  fi

  # Deterministic archive: sorted names, fixed owner and mtime, no gzip timestamp. The same
  # tree always gives the same bytes, so the same sha256 and a signature that can be re-checked.
  bundle=$OUT_DIR/$lane-$VERSION.tar.gz
  (cd "rules/$lane" && find . -type f -name '*.yml' | sed 's|^\./||' | LC_ALL=C sort |
    tar --owner=0 --group=0 --numeric-owner --mtime='UTC 2020-01-01' --format=ustar -cf - -T -) | gzip -n -9 > "$bundle"
  size=$(wc -c < "$bundle" | tr -d ' ')
  [ "$size" -le "$MAX_BYTES" ] || die "$lane: bundle is $size bytes, the limit is $MAX_BYTES"
  sha=$(sha256sum "$bundle" | cut -d' ' -f1)
  summary=$(summary_for "$lane")

  if [ "$DRY_RUN" = 1 ]; then
    note "$lane: DRY RUN version=$VERSION rules=$count bytes=$size sha256=$sha summary='$summary'"
    published=$((published + 1))
    continue
  fi

  openssl pkeyutl -sign -rawin -inkey "$KEY" -in "$bundle" -out "$TMP/sig.bin"
  openssl pkeyutl -verify -rawin -pubin -inkey "$TMP/rules.pub" -in "$bundle" -sigfile "$TMP/sig.bin" > /dev/null ||
    die "$lane: the signature does not verify against the public half of the key"
  sig=$(base64 -w0 < "$TMP/sig.bin")

  code=$(curl -sS -o "$TMP/resp" -w '%{http_code}' --max-time 120 --retry 2 --retry-connrefused \
    -X POST "${SAMMA_URL%/}/api/v1/siem/releases" \
    -H "@$TMP/auth.hdr" \
    -H 'Content-Type: application/gzip' \
    -H "X-Samma-Lane: $lane" \
    -H "X-Samma-Version: $VERSION" \
    -H "X-Samma-Rule-Count: $count" \
    -H "X-Samma-Signature: $sig" \
    -H "X-Samma-Summary: $summary" \
    --data-binary "@$bundle") || die "$lane: the request failed"
  case "$code" in
    201) note "$lane: published version=$VERSION rules=$count sha256=$sha"; published=$((published + 1)) ;;
    409) note "$lane: version $VERSION is already published, left as is"; present=$((present + 1)) ;;
    *) die "$lane: samma.io answered HTTP $code: $(head -c 300 "$TMP/resp")" ;;
  esac
done

note "done: published=$published already-present=$present skipped=$skipped version=$VERSION$([ "$DRY_RUN" = 1 ] && echo ' (dry run)')"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Rules release $VERSION$([ "$DRY_RUN" = 1 ] && echo ' (dry run)')"
    echo "published: $published, already present: $present, skipped: $skipped"
  } >> "$GITHUB_STEP_SUMMARY"
fi
