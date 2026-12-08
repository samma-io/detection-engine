#!/usr/bin/env bash
# Offline test of hack/publish-rules.sh. No network beyond 127.0.0.1, no real key or token:
# a throwaway Ed25519 key signs, and a small local HTTP server plays the part of samma.io.
# It checks what the server really received: headers, the body bytes, and that the signature
# verifies over exactly those bytes with the public half of the key.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
T=$(mktemp -d)
SRV=
cleanup() { [ -n "$SRV" ] && kill "$SRV" 2> /dev/null || true; rm -rf "$T"; }
trap cleanup EXIT

fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }
check() { # description, command...
  local d=$1
  shift
  if "$@" > /dev/null 2>&1; then ok "$d"; else bad "$d"; fi
}

openssl genpkey -algorithm ed25519 -out "$T/rules.pem" 2> /dev/null
openssl pkey -in "$T/rules.pem" -pubout -out "$T/rules.pub"
TOKEN=test-token-not-secret-0123456789

# --- the fake samma.io -------------------------------------------------------------------
cat > "$T/server.py" <<'PY'
import base64, http.server, json, os, sys
seen = set()
out = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        lane, ver = self.headers.get("X-Samma-Lane"), self.headers.get("X-Samma-Version")
        rec = {"path": self.path, "auth": self.headers.get("Authorization"),
               "ctype": self.headers.get("Content-Type"), "lane": lane, "version": ver,
               "count": self.headers.get("X-Samma-Rule-Count"), "summary": self.headers.get("X-Samma-Summary"),
               "sig": self.headers.get("X-Samma-Signature"), "len": n}
        key = f"{lane}/{ver}"
        code = 409 if key in seen else 201
        if code == 201:
            seen.add(key)
            open(os.path.join(out, f"{lane}.tar.gz"), "wb").write(body)
        with open(os.path.join(out, "requests.jsonl"), "a") as f:
            f.write(json.dumps(rec | {"code": code}) + "\n")
        self.send_response(code)
        self.end_headers()
        self.wfile.write(b"{}")
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(os.path.join(out, "port"), "w").write(str(s.server_port))
s.serve_forever()
PY
mkdir "$T/srv"
python3 "$T/server.py" "$T/srv" &
SRV=$!
for _ in $(seq 1 50); do [ -s "$T/srv/port" ] && break; sleep 0.1; done
PORT=$(cat "$T/srv/port")
URL=http://127.0.0.1:$PORT

run() { VERSION=${VERSION:-2026.12.08-1} SAMMA_URL=$URL SIEM_PUBLISH_TOKEN=$TOKEN RULES_SIGNING_KEY="$(cat "$T/rules.pem")" "$@"; }

# 1. a real publish of one lane
out=$(run env LANES=traefik hack/publish-rules.sh 2>&1) && ok "publish exits 0" || { bad "publish exits 0"; echo "$out"; }
check "one request reached the server" test "$(wc -l < "$T/srv/requests.jsonl")" = 1
req=$(head -1 "$T/srv/requests.jsonl")
jqf() { echo "$req" | python3 -c "import json,sys; print(json.load(sys.stdin)[sys.argv[1]])" "$1"; }
check "path is /api/v1/siem/releases" test "$(jqf path)" = /api/v1/siem/releases
check "bearer token sent" test "$(jqf auth)" = "Bearer $TOKEN"
check "content type is application/gzip" test "$(jqf ctype)" = application/gzip
check "lane header" test "$(jqf lane)" = traefik
check "version header" test "$(jqf version)" = 2026.12.08-1
check "rule count header is 6" test "$(jqf count)" = 6
check "answer was 201" test "$(jqf code)" = 201
jqf sig | base64 -d > "$T/sig.bin"
check "signature is 64 raw bytes" test "$(wc -c < "$T/sig.bin" | tr -d ' ')" = 64
check "signature verifies over the received body" \
  openssl pkeyutl -verify -rawin -pubin -inkey "$T/rules.pub" -in "$T/srv/traefik.tar.gz" -sigfile "$T/sig.bin"
printf 'tampered' >> "$T/srv/traefik.tar.gz"
check "a tampered body no longer verifies" bash -c "! openssl pkeyutl -verify -rawin -pubin -inkey '$T/rules.pub' -in '$T/srv/traefik.tar.gz' -sigfile '$T/sig.bin'"

# 2. what is inside the bundle
tar -tzf "$T/srv/traefik.tar.gz" > /dev/null 2>&1 || true # tampered copy above; rebuild a clean one
VERSION=2026.12.08-1 DRY_RUN=1 LANES=traefik OUT_DIR="$T/clean" hack/publish-rules.sh > /dev/null
list=$(tar -tzf "$T/clean/traefik-2026.12.08-1.tar.gz")
check "bundle holds sigma-config.yml" grep -qx sigma-config.yml <<< "$list"
check "bundle holds the rule files" grep -q '^traefik_sql_injection.yml$' <<< "$list"
check "bundle holds only .yml files" bash -c "! grep -v '\.yml$' <<< '$list'"
check "bundle has no absolute or parent paths" bash -c "! grep -E '^/|\.\./' <<< '$list'"

# 3. determinism: same tree, same bytes
VERSION=2026.12.08-1 DRY_RUN=1 LANES=traefik OUT_DIR="$T/clean2" hack/publish-rules.sh > /dev/null
check "bundles are byte for byte reproducible" cmp "$T/clean/traefik-2026.12.08-1.tar.gz" "$T/clean2/traefik-2026.12.08-1.tar.gz"

# 4. a second run of the same version is not an error
out=$(run env LANES=traefik hack/publish-rules.sh 2>&1) && ok "re-run of a published version exits 0" || { bad "re-run exits 0"; echo "$out"; }
check "re-run reports already published" grep -q 'already published' <<< "$out"

# 5. every lane in dry run, and the examples tree is not a lane
out=$(VERSION=2026.12.08-1 DRY_RUN=1 hack/publish-rules.sh 2>&1)
check "all lanes with a sigma-config.yml are bundled" test "$(grep -c 'DRY RUN' <<< "$out")" = "$(ls rules/*/sigma-config.yml | wc -l | tr -d ' ')"
check "rules/examples is not published" bash -c "! grep -q 'examples:' <<< '$out'"

# 6. SINCE: nothing changed since HEAD, so everything is skipped
out=$(VERSION=2026.12.08-1 SINCE=HEAD DRY_RUN=1 hack/publish-rules.sh 2>&1)
check "unchanged lanes are skipped" grep -q 'published=0 already-present=0 skipped=' <<< "$out"

# 7. refusals
check "bad version is refused" bash -c "! VERSION='a/b' DRY_RUN=1 hack/publish-rules.sh"
check "empty version is refused" bash -c "! VERSION= DRY_RUN=1 hack/publish-rules.sh"
check "a bad lane name is refused" bash -c "! VERSION=1 DRY_RUN=1 LANES='../etc' hack/publish-rules.sh"
check "missing key is refused" bash -c "! VERSION=1 SAMMA_URL=$URL SIEM_PUBLISH_TOKEN=x hack/publish-rules.sh"
check "missing token is refused" bash -c "! VERSION=1 SAMMA_URL=$URL RULES_SIGNING_KEY=x hack/publish-rules.sh"
check "plain http to a remote host is refused" bash -c "! VERSION=1 SAMMA_URL=http://example.org SIEM_PUBLISH_TOKEN=x RULES_SIGNING_KEY=x hack/publish-rules.sh"
openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out "$T/rsa.pem" 2> /dev/null
check "a non-Ed25519 key is refused" bash -c "! VERSION=1 SAMMA_URL=$URL SIEM_PUBLISH_TOKEN=x RULES_SIGNING_KEY=\"\$(cat $T/rsa.pem)\" LANES=traefik hack/publish-rules.sh"

# 8. no secret in any output
out=$(run env VERSION=2026.12.08-2 LANES=traefik hack/publish-rules.sh 2>&1)
check "the token is never printed" bash -c "! grep -q '$TOKEN' <<< '$out'"
check "the key is never printed" bash -c "! grep -q 'PRIVATE KEY' <<< '$out'"

[ "$fail" = 0 ] && echo "all publish-rules checks passed" || { echo "publish-rules checks FAILED"; exit 1; }
