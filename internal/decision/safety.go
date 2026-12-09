package decision

import (
	"fmt"
	"net/netip"
)

// This file is the one place the hard safety rules are written down.
//
//  1. A BLOCK can never cover (even partly) a protected range or anything on
//     the local allowlist.
//  2. A BLOCK must be narrow: not wider than /16 (IPv4) or /32 (IPv6).
//  3. An ALLOW always wins over a BLOCK for the same address (see Lookup).
//
// Rule 1 is checked on overlap, not containment, so a /16 that merely clips a
// private network is refused too.

// Narrowest-allowed limits for a block target.
const (
	MinBlockBits4 = 16
	MinBlockBits6 = 32
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var docRanges = mustPrefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")

var protectedRanges = append(mustPrefixes(
	"0.0.0.0/8",      // "this network", includes unspecified
	"10.0.0.0/8",     // RFC1918
	"100.64.0.0/10",  // CGNAT
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // link-local
	"172.16.0.0/12",  // RFC1918
	"192.0.0.0/24",   // IETF protocol assignments
	"192.168.0.0/16", // RFC1918
	"198.18.0.0/15",  // benchmarking
	"224.0.0.0/4",    // multicast
	"240.0.0.0/4",    // reserved, includes broadcast
	"::/128",         // unspecified
	"::1/128",        // loopback
	"fc00::/7",       // ULA
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
), docRanges...)

func overlaps(list []netip.Prefix, p netip.Prefix) bool {
	for _, q := range list {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
}

// checkTarget applies the size and protection rules to a normalised prefix.
// protected is the active protected list; allowlist is the operator's own.
func checkTarget(p netip.Prefix, action Action, protected, allowlist []netip.Prefix) error {
	if p.Bits() == 0 {
		return fmt.Errorf("%w: %s", ErrTooBroad, p)
	}
	if action != Block {
		return nil
	}
	min := MinBlockBits4
	if p.Addr().Is6() {
		min = MinBlockBits6
	}
	if p.Bits() < min {
		return fmt.Errorf("%w: %s is wider than /%d", ErrTooBroad, p, min)
	}
	if overlaps(protected, p) || overlaps(allowlist, p) {
		return fmt.Errorf("%w: %s", ErrUnsafeBlock, p)
	}
	return nil
}

// IsProtected reports whether a is in a range that can never be blocked.
func IsProtected(a netip.Addr) bool {
	a = normAddr(a)
	for _, q := range protectedRanges {
		if q.Contains(a) {
			return true
		}
	}
	return false
}
