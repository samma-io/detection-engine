package rules

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/samma-io/detection-engine/internal/metrics"
)

// snapshot is one immutable compiled ruleset and its version. It is published
// whole through an atomic pointer, so a reader sees all of it or none of it.
type snapshot struct {
	set     *Set
	version string
}

// Active is the ruleset the engine is matching against right now.
//
// Workers call Set() once per object and use the result for that whole
// object. Reload builds and fully compiles a replacement off to the side and
// only then swaps the pointer, so no event is matched against a half-loaded
// set and no event is dropped while a reload runs. A Set is immutable, so the
// old one stays valid for whoever still holds it.
type Active struct {
	cur atomic.Pointer[snapshot]
	mu  sync.Mutex // serialises reloads; readers never take it
}

// Current returns the active ruleset and its version, or (nil, "") before the
// first successful Reload.
func (a *Active) Current() (*Set, string) {
	if s := a.cur.Load(); s != nil {
		return s.set, s.version
	}
	return nil, ""
}

// Set returns the active ruleset, or nil before the first successful Reload.
func (a *Active) Set() *Set {
	s, _ := a.Current()
	return s
}

// Version returns the active ruleset's version, or "" before the first load.
func (a *Active) Version() string {
	_, v := a.Current()
	return v
}

// Reload loads the ruleset from the store and swaps it in.
//
// It applies the same admission as startup: every rule must compile and the
// set must not be empty (Load -> Compile, the function internal/rulecheck
// runs in CI; rulecheck's positive-case and lint checks need .tests.yml
// sidecars that are not shipped, so they stay CI-only). On any error the
// previous ruleset stays active, the reason is logged and
// detection_ruleset_reloads_total{result="failed"} is incremented. It reports
// whether a new ruleset was swapped in; identical content is not.
func (a *Active) Reload(ctx context.Context, store Store, bucket, prefix, configFile string, log *slog.Logger) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	res, err := Load(ctx, store, bucket, prefix, configFile, log)
	if err != nil {
		metrics.RulesetReloads.WithLabelValues("failed").Inc()
		log.Error("ruleset reload failed, keeping the active ruleset",
			"active_version", a.Version(), "err", err)
		return false, err
	}

	prev := a.cur.Load()
	if prev != nil && prev.version == res.Version {
		metrics.RulesetReloads.WithLabelValues("unchanged").Inc()
		log.Info("ruleset reload found no change", "version", res.Version)
		return false, nil
	}

	a.cur.Store(&snapshot{set: res.Set, version: res.Version})

	metrics.RulesLoaded.Reset()
	for level, n := range res.LevelCounts() {
		metrics.RulesLoaded.WithLabelValues(level).Set(float64(n))
	}
	metrics.RulesetInfo.Reset()
	metrics.RulesetInfo.WithLabelValues(res.Version).Set(1)

	if prev == nil {
		res.LogLoaded(log)
		log.Info("ruleset active", "version", res.Version, "rules", res.Set.Len())
		return true, nil
	}
	metrics.RulesetReloads.WithLabelValues("swapped").Inc()
	log.Info("ruleset swapped",
		"from_version", prev.version, "version", res.Version, "rules", res.Set.Len())
	return true, nil
}
