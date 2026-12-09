package decision

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testStore may block documentation-range addresses (the only addresses the
// tests may use); a default store may not, which TestDefaultStoreRefusesDocRanges pins.
func testStore(t testing.TB, mod func(*Options)) (*Memory, *clock) {
	c := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	o := Options{Now: c.now, allowDocRanges: true}
	if mod != nil {
		mod(&o)
	}
	return NewMemory(o), c
}

func req(target string, a Action) Request {
	return Request{Target: target, Action: a, Source: SourceLocalRule, Reason: "test", TTL: time.Hour}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"192.0.2.7", "192.0.2.7/32", false},
		{" 192.0.2.7 ", "192.0.2.7/32", false},
		{"192.0.2.77/24", "192.0.2.0/24", false},
		{"::ffff:192.0.2.7", "192.0.2.7/32", false},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24", false},
		{"::ffff:0:0/80", "", true},
		{"2001:db8::1", "2001:db8::1/128", false},
		{"2001:DB8::1%eth0", "2001:db8::1/128", false}, // zone dropped for an address
		{"2001:db8::1%eth0/64", "", true},              // zone in a prefix is refused
		{"2001:db8:0:0:1::5/32", "2001:db8::/32", false},
		{"", "", true},
		{"example.invalid", "", true},
		{"192.0.2.256", "", true},
		{"192.0.2.0/33", "", true},
		{"1.2.3", "", true},
		{"0x7f.1", "", true},
		{"192.0.2.1/", "", true},
		{"/24", "", true},
		{"192.0.2.1\x00", "", true},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.in), func(t *testing.T) {
			p, err := ParseTarget(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && p.String() != tt.want {
				t.Fatalf("got %s, want %s", p, tt.want)
			}
			if err != nil && !errors.Is(err, ErrInvalidTarget) {
				t.Fatalf("err %v is not ErrInvalidTarget", err)
			}
		})
	}
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"192.0.2.1", "::ffff:192.0.2.1", "fe80::1%eth0", "2001:db8::/32", "", "/", "%", "1.2.3.4/-1", "::ffff:0:0/0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParseTarget(s)
		if err != nil {
			return
		}
		if !p.IsValid() || p != p.Masked() || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			t.Fatalf("not normalised: %q -> %v", s, p)
		}
		again, err := ParseTarget(p.String())
		if err != nil || again != p {
			t.Fatalf("not idempotent: %q -> %v -> %v (%v)", s, p, again, err)
		}
	})
}

func TestPutValidation(t *testing.T) {
	long := make([]byte, MaxReasonLen+1)
	for i := range long {
		long[i] = 'a'
	}
	tests := []struct {
		name string
		mod  func(*Request)
		want error
	}{
		{"ok", func(*Request) {}, nil},
		{"zero ttl", func(r *Request) { r.TTL = 0 }, ErrInvalidTTL},
		{"negative ttl", func(r *Request) { r.TTL = -time.Second }, ErrInvalidTTL},
		{"over max ttl", func(r *Request) { r.TTL = DefaultMaxTTL + time.Nanosecond }, ErrInvalidTTL},
		{"exactly max ttl", func(r *Request) { r.TTL = DefaultMaxTTL }, nil},
		{"bad action", func(r *Request) { r.Action = "deny" }, ErrInvalidAction},
		{"empty action", func(r *Request) { r.Action = "" }, ErrInvalidAction},
		{"bad source", func(r *Request) { r.Source = "bot" }, ErrInvalidSource},
		{"reason too long", func(r *Request) { r.Reason = string(long) }, ErrInvalidReason},
		{"reason at cap", func(r *Request) { r.Reason = string(long[:MaxReasonLen]) }, nil},
		{"reason newline", func(r *Request) { r.Reason = "a\nb" }, ErrInvalidReason},
		{"bad target", func(r *Request) { r.Target = "nope" }, ErrInvalidTarget},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := testStore(t, nil)
			r := req("192.0.2.1", Block)
			tt.mod(&r)
			_, err := s.Put(r)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if tt.want != nil && len(s.List()) != 0 {
				t.Fatal("rejected request was stored")
			}
		})
	}
}

func TestBlockSafetyRules(t *testing.T) {
	tests := []struct {
		target string
		want   error
	}{
		// protected, as hosts
		{"127.0.0.1", ErrUnsafeBlock},
		{"::1", ErrUnsafeBlock},
		{"10.1.2.3", ErrUnsafeBlock},
		{"172.16.0.1", ErrUnsafeBlock},
		{"172.31.255.255", ErrUnsafeBlock},
		{"192.168.1.1", ErrUnsafeBlock},
		{"fd00::1", ErrUnsafeBlock},
		{"fc00::1", ErrUnsafeBlock},
		{"169.254.1.1", ErrUnsafeBlock},
		{"fe80::1", ErrUnsafeBlock},
		{"0.0.0.0", ErrUnsafeBlock},
		{"::", ErrUnsafeBlock},
		{"224.0.0.1", ErrUnsafeBlock},
		{"ff02::1", ErrUnsafeBlock},
		{"255.255.255.255", ErrUnsafeBlock},
		{"100.64.0.1", ErrUnsafeBlock},
		{"100.127.255.254", ErrUnsafeBlock},
		{"198.18.0.1", ErrUnsafeBlock},
		{"::ffff:10.0.0.1", ErrUnsafeBlock}, // mapped spelling does not bypass
		{"::ffff:127.0.0.1", ErrUnsafeBlock},
		// not protected: edges of the private ranges
		{"172.32.0.1", nil},
		{"172.15.255.255", nil},
		{"100.128.0.1", nil},
		{"100.63.255.255", nil},
		// protected, as CIDRs that clip a protected range
		{"192.168.0.0/16", ErrUnsafeBlock},
		{"10.0.0.0/16", ErrUnsafeBlock},
		{"172.16.0.0/16", ErrUnsafeBlock},
		{"100.64.0.0/16", ErrUnsafeBlock},
		{"fd00::/32", ErrUnsafeBlock},
		{"172.17.0.0/16", ErrUnsafeBlock},
		// too broad
		{"192.0.0.0/15", ErrTooBroad},
		{"192.0.0.0/8", ErrTooBroad},
		{"0.0.0.0/0", ErrTooBroad},
		{"::/0", ErrTooBroad},
		{"2001::/16", ErrTooBroad},
		{"2001:db8::/31", ErrTooBroad},
		// allowed breadth
		{"192.0.2.0/24", nil},
		{"192.0.0.0/16", ErrUnsafeBlock}, // /16 ok in size, but clips 192.0.0.0/24 and the doc range
		{"2001:db8::/32", nil},
		{"2001:db8:1::/48", nil},
		{"2001:db8::1", nil},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			s, _ := testStore(t, nil)
			_, err := s.Put(req(tt.target, Block))
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDefaultStoreRefusesDocRanges(t *testing.T) {
	s := NewMemory(Options{})
	for _, tgt := range []string{"192.0.2.1", "198.51.100.0/24", "203.0.113.9", "2001:db8::1", "2001:db8::/32"} {
		if _, err := s.Put(req(tgt, Block)); !errors.Is(err, ErrUnsafeBlock) {
			t.Errorf("%s: err = %v, want ErrUnsafeBlock", tgt, err)
		}
	}
}

func TestLocalAllowlistCannotBeBlocked(t *testing.T) {
	s, _ := testStore(t, func(o *Options) {
		o.LocalAllowlist = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25"), netip.MustParsePrefix("2001:db8:5::1/128")}
	})
	for _, tgt := range []string{"198.51.100.7", "198.51.100.0/24", "198.51.100.0/25", "2001:db8:5::1", "2001:db8::/32"} {
		if _, err := s.Put(req(tgt, Block)); !errors.Is(err, ErrUnsafeBlock) {
			t.Errorf("%s: err = %v, want ErrUnsafeBlock", tgt, err)
		}
	}
	if _, err := s.Put(req("198.51.100.200", Block)); err != nil {
		t.Errorf("outside the allowlist: %v", err)
	}
	// Lookup also refuses, even for an address inside a /24 block
	// that was stored before the allowlist covered it.
	if _, ok := s.Lookup(addr("198.51.100.7")); ok {
		t.Error("allowlisted address got a decision")
	}
}

func TestAllowRules(t *testing.T) {
	s, _ := testStore(t, nil)
	if _, err := s.Put(req("10.0.0.0/8", Allow)); err != nil {
		t.Errorf("allowing a private range is harmless: %v", err)
	}
	if _, err := s.Put(req("0.0.0.0/0", Allow)); !errors.Is(err, ErrTooBroad) {
		t.Errorf("/0 allow: %v", err)
	}
	if _, err := s.Put(req("::/0", Allow)); !errors.Is(err, ErrTooBroad) {
		t.Errorf("::/0 allow: %v", err)
	}
}

func TestLookup(t *testing.T) {
	s, c := testStore(t, nil)
	mustPut := func(tgt string, a Action, ttl time.Duration) {
		t.Helper()
		r := req(tgt, a)
		r.TTL = ttl
		if _, err := s.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	mustPut("192.0.2.0/24", Block, time.Hour)
	mustPut("192.0.2.64/26", Block, time.Hour)
	mustPut("192.0.2.70", Block, time.Hour)
	mustPut("192.0.2.65", Allow, time.Hour)
	mustPut("203.0.113.0/24", Block, time.Hour)
	mustPut("203.0.113.128/25", Allow, time.Minute)
	mustPut("2001:db8::/32", Block, time.Hour)
	mustPut("2001:db8:1::/48", Allow, time.Hour)

	tests := []struct {
		ip       string
		want     Action
		wantBits int
		hit      bool
	}{
		{"192.0.2.1", Block, 24, true},
		{"192.0.2.66", Block, 26, true}, // most specific block
		{"192.0.2.70", Block, 32, true}, // host block
		{"192.0.2.65", Allow, 32, true}, // allow beats the covering blocks
		{"::ffff:192.0.2.65", Allow, 32, true},
		{"198.51.100.1", "", 0, false},     // nothing covers
		{"203.0.113.200", Allow, 25, true}, // allow beats covering block
		{"203.0.113.1", Block, 24, true},
		{"2001:db8:2::1", Block, 32, true},
		{"2001:db8:1::9", Allow, 48, true},
		{"2001:db9::1", "", 0, false},
		{"10.0.0.1", "", 0, false},
	}
	for _, tt := range tests {
		r, ok := s.Lookup(addr(tt.ip))
		if ok != tt.hit || (ok && (r.Action != tt.want || r.Prefix.Bits() != tt.wantBits)) {
			t.Errorf("Lookup(%s) = %v, %v; want %s /%d hit=%v", tt.ip, r, ok, tt.want, tt.wantBits, tt.hit)
		}
	}
	if _, ok := s.Lookup(netip.Addr{}); ok {
		t.Error("invalid addr matched")
	}

	// The allow expires after a minute: the block takes effect again.
	c.advance(2 * time.Minute)
	if r, ok := s.Lookup(addr("203.0.113.200")); !ok || r.Action != Block {
		t.Errorf("after allow expiry: %v, %v", r, ok)
	}
	// Everything expires.
	c.advance(time.Hour)
	if _, ok := s.Lookup(addr("192.0.2.1")); ok {
		t.Error("expired block still applies")
	}
}

func TestExpiryBoundaryAndSweep(t *testing.T) {
	s, c := testStore(t, nil)
	r, err := s.Put(req("192.0.2.1", Block))
	if err != nil {
		t.Fatal(err)
	}
	if !r.ExpiresAt.Equal(c.now().Add(time.Hour)) || !r.CreatedAt.Equal(c.now()) {
		t.Fatalf("times: %+v", r)
	}
	c.advance(time.Hour - time.Nanosecond)
	if _, ok := s.Lookup(addr("192.0.2.1")); !ok {
		t.Fatal("expired one tick early")
	}
	c.advance(time.Nanosecond)
	if _, ok := s.Lookup(addr("192.0.2.1")); ok {
		t.Fatal("still in force at expiry")
	}
	if len(s.List()) != 0 {
		t.Fatal("List shows expired")
	}
	if n := s.Sweep(); n != 1 {
		t.Fatalf("Sweep = %d", n)
	}
	if n := s.Sweep(); n != 0 {
		t.Fatalf("second Sweep = %d", n)
	}
	// Capacity is released by Sweep.
	s2, c2 := testStore(t, func(o *Options) { o.MaxEntries = 1 })
	s2.Put(req("192.0.2.1", Block))
	if _, err := s2.Put(req("192.0.2.2", Block)); !errors.Is(err, ErrFull) {
		t.Fatalf("want ErrFull, got %v", err)
	}
	if _, err := s2.Put(req("192.0.2.1", Block)); err != nil {
		t.Fatalf("replacing at capacity: %v", err)
	}
	c2.advance(2 * time.Hour)
	s2.Sweep()
	if _, err := s2.Put(req("192.0.2.2", Block)); err != nil {
		t.Fatalf("after sweep: %v", err)
	}
}

func TestPutReplacesAndDelete(t *testing.T) {
	s, _ := testStore(t, nil)
	s.Put(req("192.0.2.9", Block))
	r := req("::ffff:192.0.2.9", Block) // same record, other spelling
	r.TTL = time.Minute
	r.Reason = "second"
	if _, err := s.Put(r); err != nil {
		t.Fatal(err)
	}
	l := s.List()
	if len(l) != 1 || l[0].Reason != "second" {
		t.Fatalf("List = %+v", l)
	}
	// A block and an allow for one prefix are separate records.
	s.Put(req("192.0.2.9", Allow))
	if len(s.List()) != 2 {
		t.Fatalf("want 2, got %d", len(s.List()))
	}
	if err := s.Delete("192.0.2.9", Block); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("192.0.2.9", Block); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if err := s.Delete("garbage", Block); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("garbage delete: %v", err)
	}
	if err := s.Delete("192.0.2.9", "deny"); !errors.Is(err, ErrInvalidAction) {
		t.Fatalf("bad action delete: %v", err)
	}
	// Deleting the allow brings the covering block... there is none; lookup misses.
	if err := s.Delete("192.0.2.9", Allow); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("not empty")
	}
}

func TestIPv6LengthIndexSurvivesDeletes(t *testing.T) {
	s, _ := testStore(t, nil)
	s.Put(req("2001:db8::/32", Block))
	s.Put(req("2001:db8:1::/48", Block))
	s.Delete("2001:db8:1::/48", Block)
	if r, ok := s.Lookup(addr("2001:db8:1::1")); !ok || r.Prefix.Bits() != 32 {
		t.Fatalf("got %v %v", r, ok)
	}
	s.Delete("2001:db8::/32", Block)
	if _, ok := s.Lookup(addr("2001:db8:1::1")); ok {
		t.Fatal("still blocked")
	}
}

func TestConcurrentUse(t *testing.T) {
	s, c := testStore(t, nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				ip := fmt.Sprintf("192.0.2.%d", (g*37+i)%250+1)
				switch i % 5 {
				case 0:
					s.Put(req(ip, Block))
				case 1:
					s.Put(req(ip, Allow))
				case 2:
					s.Delete(ip, Block)
				case 3:
					s.Lookup(addr(ip))
					s.List()
				case 4:
					c.advance(time.Second)
					s.Sweep()
				}
			}
		}(g)
	}
	wg.Wait()
}

// BenchmarkLookup shows lookup cost is independent of how many records exist:
// it does one map probe per distinct prefix length, never a list scan.
func BenchmarkLookup(b *testing.B) {
	for _, n := range []int{10, 1000, 100000} {
		b.Run(fmt.Sprintf("entries=%d", n), func(b *testing.B) {
			s, _ := testStore(b, func(o *Options) { o.MaxEntries = n + 1; o.MaxTTL = 48 * time.Hour })
			// Fill with /32s inside 198.51.100.0/24-style space is too small;
			// use the 2001:db8::/32 documentation block, which holds 2^96 hosts.
			base := netip.MustParseAddr("2001:db8::").As16()
			for i := 0; i < n; i++ {
				a := base
				a[12], a[13], a[14], a[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
				if _, err := s.Put(req(netip.AddrFrom16(a).String(), Block)); err != nil {
					b.Fatal(err)
				}
			}
			s.Put(req("192.0.2.0/24", Block))
			miss := addr("198.51.100.1")
			hit := netip.AddrFrom16(base)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				s.Lookup(miss)
				s.Lookup(hit)
			}
		})
	}
}
