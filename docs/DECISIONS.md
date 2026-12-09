# Decisions store

`internal/decision` is the record and store for active response: an address or
CIDR that is blocked or allowed until an expiry. A later ForwardAuth gate reads
it to return 403 for blocked clients. This package is only the data layer: no
gate, no alert destination, no engine wiring.

## The record

| Field | Meaning |
|---|---|
| `prefix` | Address or CIDR, normalised: masked, IPv4-mapped IPv6 unmapped, zone dropped. A single address is `/32` or `/128`. |
| `action` | `block` or `allow` |
| `source` | `local-rule`, `community-feed` or `manual` |
| `reason` | Short text, at most 256 bytes, no control characters |
| `created_at`, `expires_at` | Stamped by the store from its clock. Callers pass a TTL, never a time. |

`Put` rejects a TTL that is zero, negative or above `MaxTTL` (default 24h). It
does not clamp: a caller asking for a week gets an error, not a day.

## Safety rules

All in `safety.go`, enforced by every store:

1. A BLOCK is refused if its prefix overlaps (not just sits inside) loopback,
   private (RFC1918, ULA), link-local, unspecified, multicast, CGNAT,
   benchmarking/reserved/broadcast space, the documentation ranges, or any
   range on the local allowlist.
2. A BLOCK must be `/16` or narrower for IPv4 and `/32` or narrower for IPv6.
   `/0` is refused for ALLOW too.
3. ALLOW always wins. `Lookup` returns an unexpired ALLOW covering the address
   before looking at blocks, whatever the prefix lengths.
4. `Lookup` also never returns a block for a protected or allowlisted address,
   so a record that got in some other way still cannot bite.

IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unmapped before every check, so it
cannot be used to dodge rule 1. Not handled: other IPv4-in-IPv6 embeddings
(NAT64, 6to4, Teredo); they are treated as the ordinary IPv6 they are.

## Lookup cost

Records are indexed by prefix length: one hash map per length. A lookup does
one probe per distinct length present, longest first, so cost depends on the
number of lengths (at most 33 for IPv4, 129 for IPv6, normally a handful) and
not on the number of records. `BenchmarkLookup` runs at 10, 1,000 and 100,000
entries to show this.

## Backing store: the open choice

Shipped: the `Store` interface and an in-memory implementation. Not shipped:
a JetStream KV implementation. `internal/natsadapt` only wraps a consumer
fetch and a publish, so KV would be new code anyway, and a gate needs more than
KV gives:

- KV is a key-to-value lookup. The gate asks "is this address covered by any
  prefix", which KV cannot answer without scanning keys.
- Per-key TTL needs a recent NATS server and stream settings the deployment
  has not been checked for.

Recommendation for the gate: keep the in-memory store (this package) as the
read path in the gate process, fed from a JetStream KV bucket (or a stream)
that the alert destination writes. The gate loads the bucket on start and
follows a watch, calling `Put` with the remaining TTL. Alternatives:
a single in-process store written by a gate-owned endpoint (simplest, loses
state on restart, no sharing between replicas); S3 snapshot polled by the gate
(fits the rest of the AWS pipeline, slow to propagate). That choice belongs to
the gate ticket.
