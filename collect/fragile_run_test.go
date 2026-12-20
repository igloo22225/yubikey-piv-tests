package collect

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func TestFragileIDsAndIsolation(t *testing.T) {
	for _, id := range []string{"G.fragile_overwrite.0", "G.fragile_overwrite.3001", "G.fragile_delete.01", "G.fragile_delete.+1", "G.fragile_delete.-1", "G.fragile_delete.1.0", "G.fragile_create.1", fragileBaseline} {
		if _, _, ok := FragileTrialID(id); ok {
			t.Errorf("accepted %q as a trial", id)
		}
	}
	for _, trial := range []fragileTrial{{"overwrite", 1}, {"delete", 3000}} {
		op, size, ok := FragileTrialID(trial.id())
		if !ok || op != trial.op || size != trial.size {
			t.Errorf("did not parse %q", trial.id())
		}
		if _, err := (Options{Only: []string{trial.id()}}).Selected(); err == nil {
			t.Fatal("ordinary selection includes fragile trial")
		}
	}
	r := NewReport("fake", DeviceInfo{Serial: 1, Reader: "fixture", Firmware: "4.3.7"})
	for _, marker := range []string{fragileBaseline, "G.fragile_delete.3000", "G.fragile_bogus.2"} {
		r.ActiveProbe = marker
		if !IsFragileCheckpoint(r) || Run(t.Context(), noCard{t}, r, Options{ConfirmReset: 1}) == nil {
			t.Errorf("ordinary run accepted active %s", marker)
		}
	}
	r.ActiveProbe = ""
	r.Probes["G.fragile_overwrite.3000"] = ProbeResult{Status: "ok"}
	if !IsFragileCheckpoint(r) || Run(t.Context(), noCard{t}, r, Options{ConfirmReset: 1}) == nil {
		t.Fatal("ordinary run accepted isolated trial evidence")
	}
}

func TestFragileSearch(t *testing.T) {
	const lostAt = "delete: largest observed clean B=1499 bytes; smallest observed non-clean B=1500 bytes; smallest observed response_lost B="
	for _, tc := range []struct {
		name              string
		overwrite, delete int    // first failure; 3001 means no measured failure
		ceiling, boundary string // non-clean delete outcomes at 3000 and below; crash when empty
		want              []string
		mapping           bool
	}{
		{"both clean", 3001, 3001, "", "", []string{"fragileObject=0 for tested layout"}, true},
		{"adjacent at top", 3000, 3000, "", "", []string{"fragileObject=2999 for tested layout; first failing B=3000"}, true},
		{"adjacent at bottom", 2, 2, "", "", []string{"fragileObject=1 for tested layout; first failing B=2"}, true},
		{"different thresholds", 99, 100, "", "", []string{"delete: largest safe B=99 bytes, first failing B=100"}, false},
		{"only one operation failed", 3001, 3000, "", "", []string{"delete: largest safe B=2999 bytes, first failing B=3000"}, false},
		{"lower bound", 1, 1, "", "", []string{"largest safe width outside measured range"}, false},
		// Same transition for overwrite, so a numeric mapping would otherwise agree.
		{"response lost then crash", 1500, 1500, fragileResponseLost, "crash",
			[]string{lostAt + "3000 bytes", "smallest observed transport disruption with recovery B=1500 bytes", "No numeric fragileObject"}, false},
		{"crash then response lost", 1500, 1500, "crash", fragileResponseLost,
			[]string{lostAt + "1500 bytes", "smallest observed transport disruption with recovery B=3000 bytes", "No numeric fragileObject"}, false},
		{"response lost throughout", 1500, 1500, fragileResponseLost, fragileResponseLost, []string{lostAt + "1500 bytes", "No numeric fragileObject"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outcomes := make(map[fragileTrial]string)
			for i := 0; ; i++ {
				next, lines, err := nextFragileTrial(outcomes, "")
				if err != nil || i > 30 {
					t.Fatalf("invalid search: %v", err)
				}
				if next.op == "" {
					summary := strings.Join(lines, "\n")
					for _, want := range tc.want {
						if !strings.Contains(summary, want) {
							t.Fatalf("missing %q: %s", want, summary)
						}
					}
					if strings.Contains(summary, "fragileObject=") != tc.mapping {
						t.Fatalf("wrong mapping: %s", summary)
					}
					break
				}
				if i == 0 && next != (fragileTrial{"overwrite", 3000}) {
					t.Fatalf("unexpected first trial: %+v", next)
				}
				firstFailure := tc.overwrite
				if next.op == "delete" {
					firstFailure = tc.delete
				}
				outcomes[next] = "clean"
				if next.size >= firstFailure {
					outcomes[next] = "crash"
					if next.op == "delete" && tc.boundary != "" {
						outcomes[next] = tc.boundary
						if next.size == fragileCeiling {
							outcomes[next] = tc.ceiling
						}
					}
				}
			}
		})
	}
	lost := map[fragileTrial]string{{"delete", fragileCeiling}: fragileResponseLost, {"delete", 1}: fragileResponseLost}
	if next, lines, err := nextFragileTrial(lost, "delete"); err != nil || next.op != "" || !strings.Contains(strings.Join(lines, " "), "no clean B observed; smallest observed non-clean B=1 bytes") {
		t.Fatalf("lost at the lower control: %v, %v", lines, err)
	}
	for _, cases := range []map[fragileTrial]string{
		{{"delete", 3000}: "clean"},
		{{"overwrite", 3000}: "clean", {"overwrite", 2999}: "crash"},
		{{"overwrite", 3000}: "failed_transport"},
	} {
		if _, _, err := nextFragileTrial(cases, ""); err == nil {
			t.Fatal("accepted missing, inconsistent or inconclusive trial")
		}
	}
}

func newFragileRun(t *testing.T, fw *fakeyk.Firmware) (smartcard.Backend, *Report, Options) {
	t.Helper()
	const serial = 87231
	b := fakeyk.NewBackend(fakeyk.New(fw, serial)) // modeled crashes are expected for 4.3.7
	readers, _ := b.Readers()
	r, err := Inspect("fake", b, readers[0], serial)
	if err != nil {
		t.Fatal(err)
	}
	return b, r, Options{ConfirmReset: serial, Transcript: true, Checkpoint: func(*Report) error { return nil }}
}

func TestFragileRunCleanAndMerged(t *testing.T) {
	b, r, o := newFragileRun(t, fakeyk.Firmware571)
	if err := RunFragile(t.Context(), b, r, o); err != nil {
		t.Fatal(err)
	}
	if len(r.Probes) != 2 {
		t.Fatalf("clean run used %d trials", len(r.Probes))
	}
	if err := RunFragile(t.Context(), noCard{t}, r, o); err != nil {
		t.Fatalf("completed resume: %v", err)
	}
	ordinary := NewReport("fake", r.Device)
	ordinary.Cleanup = "factory_reset"
	ordinary.Probes["A.version_serial"] = ProbeResult{Status: "ok"}
	merge := func() *Report {
		merged, err := MergeReports(ordinary, r)
		if err != nil {
			t.Fatal(err)
		}
		return merged
	}
	if _, err := CheckFragileEvidence(merge()); err != nil {
		t.Fatalf("merged evidence: %v", err)
	}
	if err := RunFragile(t.Context(), noCard{t}, merge(), o); err == nil {
		t.Fatal("resumed a merged report")
	}
	for _, tc := range []struct {
		name    string
		corrupt func(*Report)
	}{
		{"different device", func(m *Report) { m.Device.Serial++ }},
		{"noncanonical isolated ID", func(m *Report) { m.Probes["G.fragile_delete.03000"] = ProbeResult{Status: "ok"} }},
		{"one of two clean trials", func(m *Report) { delete(m.Probes, "G.fragile_overwrite.3000") }},
		{"unconfirmed post-trial reset", func(m *Report) {
			p := m.Probes["G.fragile_overwrite.3000"]
			p.Facts = maps.Clone(p.Facts)
			p.Facts["post_trial_reset"] = "failed"
			m.Probes["G.fragile_overwrite.3000"] = p
		}},
	} {
		m := merge()
		tc.corrupt(m)
		if _, err := CheckFragileEvidence(m); err == nil {
			t.Errorf("accepted %s", tc.name)
		}
	}
	// Resume accepts a completed trial only with its confirmed reset.
	p := r.Probes["G.fragile_delete.3000"]
	p.Facts = maps.Clone(p.Facts)
	delete(p.Facts, "post_trial_reset")
	r.Probes["G.fragile_delete.3000"] = p
	if err := RunFragile(t.Context(), noCard{t}, r, o); err == nil || !strings.Contains(err.Error(), "post-trial factory reset unconfirmed") {
		t.Fatalf("resume accepted an unconfirmed reset: %v", err)
	}
}

func TestFragileRunCheckpointBeforeCleanup(t *testing.T) {
	b, r, o := newFragileRun(t, fakeyk.Firmware437)
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	stop := errors.New("stop before destructive cleanup")
	const id = "G.fragile_overwrite.3000"
	var resultSaves int
	o.Checkpoint = func(r *Report) error {
		if r.ActiveProbe == fragilePostReset+id && r.Probes[id].Status == "crash_recovered" {
			return stop // most recent durable image still marks this trial active
		}
		if r.Probes[id].Status == "crash_recovered" {
			resultSaves++
		}
		return SaveReport(path, r)
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) || resultSaves == 0 {
		t.Fatalf("crash did not reach durable pre-cleanup checkpoint: %v", err)
	}
	r, err := LoadReport(path)
	if err != nil || r.ActiveProbe != id || r.Cleanup != "reset_pending" {
		t.Fatalf("wrong checkpoint: %v", err)
	}
	if _, err := CheckFragileEvidence(r); err == nil {
		t.Fatal("unclean capture accepted")
	}
	o.Notice = func(s string) {
		if s == id {
			t.Error("valid recovered trigger repeated on resume")
		}
	}
	o.Checkpoint = func(r *Report) error { return nil }
	if err := RunFragile(t.Context(), b, r, o); err != nil {
		t.Fatal(err)
	}
	lines, err := CheckFragileEvidence(r)
	if err != nil || !strings.Contains(strings.Join(lines, "\n"), "fragileObject=2805 for tested layout; first failing B=2806") {
		t.Fatalf("wrong checked boundary: %v, %v", lines, err)
	}
	r.Source = "hardware"
	run := r.Runs[r.RunID]
	run.Backend = "pcsc"
	r.Runs[r.RunID] = run
	if _, err := CheckFragileEvidence(r); err == nil {
		t.Fatal("simulated crash passed as physical evidence")
	}
}

func TestFragileRunGuardsBeforeConnect(t *testing.T) {
	_, r, opts := newFragileRun(t, fakeyk.Firmware571)
	for _, change := range []func(*Options){
		func(o *Options) { o.ConfirmReset++ }, func(o *Options) { o.Transcript = false },
		func(o *Options) { o.Checkpoint = nil }, func(o *Options) { o.Only = []string{"G.fragile_delete.1"} },
	} {
		o := opts
		change(&o)
		if RunFragile(t.Context(), noCard{t}, r, o) == nil {
			t.Fatal("invalid options accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RunFragile(ctx, noCard{t}, r, opts); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r.Cleanup = "reset_pending"
	for _, active := range []string{"baseline", "G.fragile_delete.1", "G.fragile_overwrite.2999"} {
		r.ActiveProbe = active
		if RunFragile(t.Context(), noCard{t}, r, opts) == nil {
			t.Fatalf("accepted out-of-order active %q", active)
		}
	}
}

func TestFragileIncompleteRecoveryPreservesObjects(t *testing.T) {
	b, r, o := newFragileRun(t, fakeyk.Firmware437)
	const id = "G.fragile_overwrite.3000"
	stop := errors.New("injected interruption after trigger")
	o.Checkpoint = func(r *Report) error {
		p := r.Probes[id]
		if p.Facts["trigger_kind"] == "simulated_crash" && p.Facts["recovery"] == nil {
			return stop
		}
		return nil
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) {
		t.Fatalf("missing interrupted capture: %v", err)
	}
	if r.ActiveProbe != id || r.Cleanup != "reset_pending" || len(r.Probes) != 1 {
		t.Fatalf("incomplete trial must stay active: active=%q cleanup=%q", r.ActiveProbe, r.Cleanup)
	}
	before := append([]Observation(nil), r.Probes[id].Observations...)
	o.Checkpoint = func(r *Report) error {
		if r.ActiveProbe != id {
			t.Fatalf("unverified result authorized cleanup/advance: %q", r.ActiveProbe)
		}
		return nil
	}
	err := RunFragile(t.Context(), b, r, o)
	p := r.Probes[id]
	if err == nil || p.Facts["resume_a"] != "absent" || p.Facts["resume_b"] != "intact" || len(p.Observations) <= len(before) {
		t.Fatalf("missing pinned pre-reset readback: %v; facts=%v", err, p.Facts)
	}
	for i, old := range before {
		if old != p.Observations[i] {
			t.Fatalf("resume replaced original exchange %d", i)
		}
	}
	if _, err := CheckFragileEvidence(r); err == nil {
		t.Fatal("incomplete recovery passed signoff")
	}
}
