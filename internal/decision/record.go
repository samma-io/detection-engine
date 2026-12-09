// Package decision is the record and store for active-response decisions: an
// address or CIDR that is blocked or allowed until an expiry. It is only the
// data layer. The alert destination writes decisions and a ForwardAuth gate
// reads them; neither exists in this package.
//
// The hard safety rules live in safety.go and are enforced by every Store, so
// a bug upstream cannot turn into an outage for the operator's own network.
package decision

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// Action is what a decision does to matching clients.
type Action string

const (
	Block Action = "block"
	Allow Action = "allow"
)

// Source says where a decision came from.
type Source string

const (
	SourceLocalRule     Source = "local-rule"
	SourceCommunityFeed Source = "community-feed"
	SourceManual        Source = "manual"
)

// MaxReasonLen caps Reason, in bytes.
const MaxReasonLen = 256

var (
	ErrInvalidTarget = errors.New("decision: invalid address or CIDR")
	ErrInvalidAction = errors.New("decision: action must be block or allow")
	ErrInvalidSource = errors.New("decision: source must be local-rule, community-feed or manual")
	ErrInvalidReason = errors.New("decision: reason too long or contains control characters")
	ErrInvalidTTL    = errors.New("decision: ttl must be positive and not above the maximum")
	ErrUnsafeBlock   = errors.New("decision: refusing to block a protected range")
	ErrTooBroad      = errors.New("decision: prefix too broad for this action")
	ErrNotFound      = errors.New("decision: not found")
	ErrFull          = errors.New("decision: store is full")
)

// Record is one stored decision. Prefix is always normalised: masked, IPv4
// unmapped, no zone. A single address is a /32 or /128.
type Record struct {
	Prefix    netip.Prefix `json:"prefix"`
	Action    Action       `json:"action"`
	Source    Source       `json:"source"`
	Reason    string       `json:"reason"`
	CreatedAt time.Time    `json:"created_at"`
	ExpiresAt time.Time    `json:"expires_at"`
}

// Expired reports whether the record is no longer in force at now.
func (r Record) Expired(now time.Time) bool { return !now.Before(r.ExpiresAt) }

// Request is what a caller hands to Put. The store stamps the times from its
// own clock, so a caller cannot back-date or pin a record.
type Request struct {
	Target string // address or CIDR, any accepted spelling
	Action Action
	Source Source
	Reason string
	TTL    time.Duration
}

// ParseAddr normalises a client address: IPv4-mapped IPv6 becomes IPv4 and a
// zone ID is dropped. Anything else that is not a literal address is an error.
func ParseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrInvalidTarget, truncate(s))
	}
	return normAddr(a), nil
}

func normAddr(a netip.Addr) netip.Addr { return a.WithZone("").Unmap() }

// ParseTarget normalises an address or CIDR to a masked prefix. A bare address
// becomes a host prefix. A prefix with a zone, or an IPv4-mapped IPv6 prefix
// shorter than the mapping (::ffff:0:0/96), is rejected rather than guessed at.
func ParseTarget(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidTarget, truncate(s))
		}
		a := p.Addr()
		if a.Is4In6() {
			// ::ffff:a.b.c.d/N: the first 96 bits are the mapping.
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("%w: %q", ErrInvalidTarget, truncate(s))
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

func validateMeta(action Action, source Source, reason string) error {
	if action != Block && action != Allow {
		return ErrInvalidAction
	}
	switch source {
	case SourceLocalRule, SourceCommunityFeed, SourceManual:
	default:
		return ErrInvalidSource
	}
	if len(reason) > MaxReasonLen {
		return ErrInvalidReason
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return ErrInvalidReason
		}
	}
	return nil
}
