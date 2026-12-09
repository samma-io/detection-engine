package decision

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Store is the decision store. All methods are safe for concurrent use.
type Store interface {
	// Put validates and stores a decision, replacing any record with the same
	// prefix and action. Times come from the store's clock.
	Put(Request) (Record, error)
	// Delete removes the record for target and action. ErrNotFound if absent.
	Delete(target string, action Action) error
	// Lookup returns the effective decision for ip: an unexpired ALLOW if one
	// covers it, otherwise the most specific unexpired BLOCK. A protected or
	// locally allowlisted address never gets a block.
	Lookup(ip netip.Addr) (Record, bool)
	// List returns every unexpired record, sorted for stable output.
	List() []Record
	// Sweep deletes expired records and returns how many it removed.
	Sweep() int
}

// Options configure a Memory store. The zero value is usable.
type Options struct {
	// MaxTTL caps Put's TTL; longer is rejected. Default 24h.
	MaxTTL time.Duration
	// MaxEntries bounds memory. Default 100000.
	MaxEntries int
	// LocalAllowlist is operator-owned ranges that can never be blocked.
	LocalAllowlist []netip.Prefix
	// Now is the clock. Default time.Now.
	Now func() time.Time

	// allowDocRanges lets tests block documentation-range addresses, which
	// are the only addresses tests may use. Unexported so production cannot
	// switch the rule off.
	allowDocRanges bool
}

const (
	DefaultMaxTTL     = 24 * time.Hour
	DefaultMaxEntries = 100000
)

// table indexes prefixes of one action by length: a lookup does one map probe
// per distinct length present (at most 33 + 129, in practice a handful), not a
// scan of every entry. It is a hash-per-length structure, which for a gate
// that is read per request beats a list and is much simpler than a radix tree.
type table struct {
	m4, m6 map[int]map[netip.Prefix]Record
	l4, l6 []int // lengths present, longest first
}

func newTable() *table {
	return &table{m4: map[int]map[netip.Prefix]Record{}, m6: map[int]map[netip.Prefix]Record{}}
}

func (t *table) maps(a netip.Addr) (map[int]map[netip.Prefix]Record, *[]int) {
	if a.Is4() {
		return t.m4, &t.l4
	}
	return t.m6, &t.l6
}

func relen(m map[int]map[netip.Prefix]Record, l *[]int) {
	*l = (*l)[:0]
	for bits, mm := range m {
		if len(mm) > 0 {
			*l = append(*l, bits)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(*l)))
}

func (t *table) put(r Record) {
	m, l := t.maps(r.Prefix.Addr())
	bits := r.Prefix.Bits()
	if m[bits] == nil {
		m[bits] = map[netip.Prefix]Record{}
	}
	_, existed := m[bits][r.Prefix]
	m[bits][r.Prefix] = r
	if !existed && len(m[bits]) == 1 {
		relen(m, l)
	}
}

func (t *table) del(p netip.Prefix) bool {
	m, l := t.maps(p.Addr())
	if _, ok := m[p.Bits()][p]; !ok {
		return false
	}
	delete(m[p.Bits()], p)
	if len(m[p.Bits()]) == 0 {
		delete(m, p.Bits())
		relen(m, l)
	}
	return true
}

// find returns the most specific unexpired record covering a.
func (t *table) find(a netip.Addr, now time.Time) (Record, bool) {
	m, l := t.maps(a)
	for _, bits := range *l {
		p, _ := a.Prefix(bits)
		if r, ok := m[bits][p]; ok && !r.Expired(now) {
			return r, true
		}
	}
	return Record{}, false
}

func (t *table) each(f func(Record)) {
	for _, m := range []map[int]map[netip.Prefix]Record{t.m4, t.m6} {
		for _, mm := range m {
			for _, r := range mm {
				f(r)
			}
		}
	}
}

// Memory is the in-memory Store.
type Memory struct {
	opts      Options
	protected []netip.Prefix

	mu     sync.RWMutex
	tables map[Action]*table
	n      int
}

var _ Store = (*Memory)(nil)

// NewMemory returns an empty in-memory store.
func NewMemory(o Options) *Memory {
	if o.MaxTTL <= 0 {
		o.MaxTTL = DefaultMaxTTL
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = DefaultMaxEntries
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	o.LocalAllowlist = append([]netip.Prefix(nil), o.LocalAllowlist...)
	for i, p := range o.LocalAllowlist {
		o.LocalAllowlist[i] = p.Masked()
	}
	prot := protectedRanges
	if o.allowDocRanges {
		prot = prot[:len(prot)-len(docRanges)]
	}
	return &Memory{opts: o, protected: prot,
		tables: map[Action]*table{Block: newTable(), Allow: newTable()}}
}

func (s *Memory) Put(req Request) (Record, error) {
	if err := validateMeta(req.Action, req.Source, req.Reason); err != nil {
		return Record{}, err
	}
	if req.TTL <= 0 || req.TTL > s.opts.MaxTTL {
		return Record{}, ErrInvalidTTL
	}
	p, err := ParseTarget(req.Target)
	if err != nil {
		return Record{}, err
	}
	if err := checkTarget(p, req.Action, s.protected, s.opts.LocalAllowlist); err != nil {
		return Record{}, err
	}
	now := s.opts.Now()
	rec := Record{Prefix: p, Action: req.Action, Source: req.Source, Reason: req.Reason,
		CreatedAt: now, ExpiresAt: now.Add(req.TTL)}

	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tables[req.Action]
	m, _ := t.maps(p.Addr())
	_, replacing := m[p.Bits()][p]
	if !replacing && s.n >= s.opts.MaxEntries {
		return Record{}, ErrFull
	}
	t.put(rec)
	if !replacing {
		s.n++
	}
	return rec, nil
}

func (s *Memory) Delete(target string, action Action) error {
	p, err := ParseTarget(target)
	if err != nil {
		return err
	}
	t, ok := s.tables[action]
	if !ok {
		return ErrInvalidAction
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !t.del(p) {
		return ErrNotFound
	}
	s.n--
	return nil
}

func (s *Memory) Lookup(ip netip.Addr) (Record, bool) {
	ip = normAddr(ip)
	if !ip.IsValid() {
		return Record{}, false
	}
	now := s.opts.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r, ok := s.tables[Allow].find(ip, now); ok {
		return r, true
	}
	// Defence in depth: even if a block somehow exists, it never applies to
	// a protected or locally allowlisted address.
	for _, q := range s.protected {
		if q.Contains(ip) {
			return Record{}, false
		}
	}
	for _, q := range s.opts.LocalAllowlist {
		if q.Contains(ip) {
			return Record{}, false
		}
	}
	return s.tables[Block].find(ip, now)
}

func (s *Memory) List() []Record {
	now := s.opts.Now()
	var out []Record
	s.mu.RLock()
	for _, t := range s.tables {
		t.each(func(r Record) {
			if !r.Expired(now) {
				out = append(out, r)
			}
		})
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Action != out[j].Action {
			return out[i].Action < out[j].Action
		}
		if c := out[i].Prefix.Addr().Compare(out[j].Prefix.Addr()); c != 0 {
			return c < 0
		}
		return out[i].Prefix.Bits() < out[j].Prefix.Bits()
	})
	return out
}

func (s *Memory) Sweep() int {
	now := s.opts.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var dead []Record
	for _, t := range s.tables {
		t.each(func(r Record) {
			if r.Expired(now) {
				dead = append(dead, r)
			}
		})
	}
	for _, r := range dead {
		s.tables[r.Action].del(r.Prefix)
	}
	s.n -= len(dead)
	return len(dead)
}
