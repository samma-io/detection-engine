package rules_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"github.com/samma-io/detection-engine/internal/metrics"
	"github.com/samma-io/detection-engine/internal/rules"
)

// otherRule matches a different event, so a swap is observable from outside.
const otherRule = `
title: Console Login Without MFA
id: 22222222-2222-2222-2222-222222222222
level: medium
detection:
  sel:
    eventName: ConsoleLogin
  condition: sel
`

func writeRules(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	laneDir := filepath.Join(dir, "aws")
	if err := os.RemoveAll(laneDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(laneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(laneDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func reload(a *rules.Active, dir string) (bool, error) {
	return a.Reload(context.Background(), rules.FSStore{Root: dir}, "", "aws/", "sigma-config.yml", quiet())
}

func counter(t *testing.T, result string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.RulesetReloads.WithLabelValues(result).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func matchCount(t *testing.T, a *rules.Active, event map[string]any) int {
	t.Helper()
	ms, _, err := a.Set().Match(context.Background(), event)
	if err != nil {
		t.Fatalf("Match: %v", err)
	}
	return len(ms)
}

func TestActive_VersionChangesOnlyWhenContentChanges(t *testing.T) {
	dir := t.TempDir()
	a := &rules.Active{}
	if a.Set() != nil || a.Version() != "" {
		t.Fatal("an unloaded Active must report no ruleset")
	}

	writeRules(t, dir, map[string]string{"a.yml": stopLogging})
	if swapped, err := reload(a, dir); err != nil || !swapped {
		t.Fatalf("first load: swapped=%v err=%v", swapped, err)
	}
	v1 := a.Version()
	if len(v1) != 12 {
		t.Fatalf("version %q, want 12 hex chars", v1)
	}

	// Same bytes again, written fresh: no swap, same version.
	writeRules(t, dir, map[string]string{"a.yml": stopLogging})
	before := a.Set()
	if swapped, err := reload(a, dir); err != nil || swapped {
		t.Fatalf("identical reload: swapped=%v err=%v", swapped, err)
	}
	if a.Version() != v1 || a.Set() != before {
		t.Error("an identical reload must not change the version or replace the set")
	}

	// A content change under the same name is a new version.
	writeRules(t, dir, map[string]string{"a.yml": stopLogging + "# edit\n"})
	if swapped, err := reload(a, dir); err != nil || !swapped {
		t.Fatalf("content change: swapped=%v err=%v", swapped, err)
	}
	v2 := a.Version()
	if v2 == v1 {
		t.Error("changing a rule's content must change the version")
	}

	// A rename with the same content is a new version too.
	writeRules(t, dir, map[string]string{"b.yml": stopLogging + "# edit\n"})
	if _, err := reload(a, dir); err != nil {
		t.Fatal(err)
	}
	if a.Version() == v2 {
		t.Error("renaming a rule file must change the version")
	}
}

func TestActive_BadReloadKeepsThePreviousRuleset(t *testing.T) {
	dir := t.TempDir()
	a := &rules.Active{}
	writeRules(t, dir, map[string]string{"a.yml": stopLogging})
	if _, err := reload(a, dir); err != nil {
		t.Fatal(err)
	}
	v1, set1 := a.Version(), a.Set()
	failedBefore := counter(t, "failed")

	bad := map[string]map[string]string{
		"empty":          {},
		"does not parse": {"a.yml": stopLogging, "broken.yml": "title: [unterminated"},
		"unsupported":    {"a.yml": stopLogging, "agg.yml": strings.Replace(otherRule, "condition: sel", "condition: sel | count() > 5", 1)},
	}
	for name, files := range bad {
		writeRules(t, dir, files)
		if swapped, err := reload(a, dir); err == nil || swapped {
			t.Errorf("%s: swapped=%v err=%v, want an error and no swap", name, swapped, err)
		}
		if a.Version() != v1 || a.Set() != set1 {
			t.Errorf("%s: the previous ruleset must stay active", name)
		}
	}
	if got := counter(t, "failed") - failedBefore; got != float64(len(bad)) {
		t.Errorf("failed reload counter moved by %v, want %d", got, len(bad))
	}
	event := map[string]any{"eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"}
	if matchCount(t, a, event) != 1 {
		t.Error("the old rules must still match after failed reloads")
	}
}

func TestActive_ReloadWhileWorkersMatch(t *testing.T) {
	dir := t.TempDir()
	a := &rules.Active{}
	writeRules(t, dir, map[string]string{"a.yml": stopLogging})
	if _, err := reload(a, dir); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var matched, wg = atomic.Int64{}, sync.WaitGroup{}
	event := map[string]any{"eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"}

	// Workers take one snapshot per "object" as the engine does. Every
	// ruleset swapped in below still contains the StopLogging rule, so a
	// dropped event or a half-built set shows up as a missing match.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				set := a.Set()
				if set == nil {
					t.Error("Set() returned nil while reloading")
					return
				}
				ms, errs, err := set.Match(context.Background(), event)
				if err != nil || len(errs) != 0 || len(ms) != 1 {
					t.Errorf("match: ms=%d errs=%v err=%v", len(ms), errs, err)
					return
				}
				matched.Add(1)
			}
		}()
	}

	for i := 0; i < 30; i++ {
		files := map[string]string{"a.yml": stopLogging}
		switch i % 3 {
		case 0: // good, different content
			files["b.yml"] = otherRule
		case 1: // bad: must be refused while workers keep matching
			files["broken.yml"] = "title: [unterminated"
		}
		writeRules(t, dir, files)
		_, _ = reload(a, dir)
	}
	// Make sure workers ran during and after the reloads.
	for start := matched.Load(); matched.Load() < start+100; {
	}
	close(stop)
	wg.Wait()

	// The last iteration (i=29, i%3==2) was good with only a.yml.
	if a.Set().Len() != 1 {
		t.Errorf("final ruleset has %d rules, want 1", a.Set().Len())
	}
}

func TestActive_SwapChangesWhatMatches(t *testing.T) {
	dir := t.TempDir()
	a := &rules.Active{}
	login := map[string]any{"eventName": "ConsoleLogin"}

	writeRules(t, dir, map[string]string{"a.yml": stopLogging})
	if _, err := reload(a, dir); err != nil {
		t.Fatal(err)
	}
	if matchCount(t, a, login) != 0 {
		t.Fatal("login must not match before the swap")
	}
	writeRules(t, dir, map[string]string{"a.yml": stopLogging, "b.yml": otherRule})
	if _, err := reload(a, dir); err != nil {
		t.Fatal(err)
	}
	if matchCount(t, a, login) != 1 {
		t.Error("login must match after the swap")
	}
}
