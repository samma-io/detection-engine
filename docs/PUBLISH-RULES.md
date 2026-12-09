# Publishing rules to samma.io

CI can publish each rule lane to samma.io as a signed bundle. SIEMs that subscribe pull the
bundles, verify them, and load them (see the exchange contract in `samma-io/app`,
`docs/siem-exchange.md`). This repo is the **publisher** only. The pull and the reload are
separate work.

## Release

```sh
git tag rules-2026.12.08-1
git push origin rules-2026.12.08-1
```

Everything after `rules-` is the version. It must match `^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$`
and is immutable per lane on samma.io. The workflow (`.github/workflows/publish-rules.yml`):

1. refuses a commit that is not on `main`;
2. runs the same checks as `ci` (race tests, `rulecheck`, the rule catalogue, scrub) and the
   publish script test;
3. packs each lane, signs it, and posts it. A lane with no change under `rules/<lane>/` since
   the previous `rules-*` tag is skipped, and the first release publishes every lane;
4. treats a `409` (already published) as success, so re-running a failed release only
   publishes what is missing.

A manual run (Actions, `publish-rules`) defaults to a **dry run**: bundles are built and
reported, nothing is sent.

## What is published

One tar.gz per lane, from `rules/<lane>/`: every `*.yml` (rules, `sigma-config.yml` and the
`*.tests.yml` files, so the receiver can run `rulecheck`). A lane is any directory under
`rules/` that has a `sigma-config.yml`; `rules/examples/` is not one. The archive is
deterministic (sorted, fixed owner and time, no gzip timestamp), so the same tree always gives
the same bytes. Limit 5 MB.

The request is `POST /api/v1/siem/releases` with `X-Samma-Lane`, `X-Samma-Version`,
`X-Samma-Rule-Count`, `X-Samma-Signature` (raw Ed25519, base64, over the exact body bytes) and
`X-Samma-Summary` (what changed since the previous release, at most 300 characters).

## Secrets and variables

| Name | Kind | What |
|---|---|---|
| `RULES_SIGNING_KEY` | secret | Ed25519 private key, PEM text. The only copy besides the offline one. |
| `SIEM_PUBLISH_TOKEN` | secret | Bearer token that samma.io accepts for releases. |
| `SAMMA_URL` | variable | https base URL of samma.io. |

The matching public key goes to the app as `SIEM_RULES_PUBLIC_KEY` and is pinned by every
SIEM that pulls. Generating and rotating the keys is a human step (aws-siem#17). The workflow
fails when a value is missing rather than publishing nothing. Putting the secrets in a GitHub
environment with required reviewers is recommended, so a tag alone cannot publish.

The script never prints the key or the token, and refuses any key that is not Ed25519.

## Local use

```sh
VERSION=2026.12.08-1 DRY_RUN=1 hack/publish-rules.sh     # build and report only
make publish-rules-test                                   # offline test: fake server, throwaway key
```
