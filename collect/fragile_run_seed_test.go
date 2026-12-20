package collect

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// stopFragileAfter runs r's arm (seeded by o.FragileSeed, if any) until the
// reset after the trial at size is pending, leaving final cleanup to do.
func stopFragileAfter(t *testing.T, b smartcard.Backend, r *Report, o Options, size int) {
	t.Helper()
	stop := errors.New("stop at measured width")
	id := (fragileTrial{o.FragileOperation, size}).id()
	o.Checkpoint = func(r *Report) error {
		if r.ActiveProbe == fragilePostReset+id {
			return stop
		}
		return nil
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

// fragileSeedRoot is the smallest valid external seed: a delete arm that
// stopped after its ceiling trial and then completed final cleanup.
func fragileSeedRoot(t *testing.T) (smartcard.Backend, *Report, Options) {
	t.Helper()
	b, root, o := newFragileRun(t, fakeyk.Firmware437)
	o.FragileOperation = "delete"
	stopFragileAfter(t, b, root, o, fragileCeiling)
	if err := ValidateFragileSeed(root, "delete"); err == nil {
		t.Fatal("unclean ceiling trial accepted as a seed")
	}
	if err := CleanupFragile(t.Context(), b, root, o); err != nil {
		t.Fatal(err)
	}
	return b, root, o
}

func TestFragileExternalSeed(t *testing.T) {
	b, seed, o := fragileSeedRoot(t)
	const op = "delete"
	upper := (fragileTrial{op, fragileCeiling}).id()
	lower := (fragileTrial{op, 1}).id()
	stop := errors.New("stop before post-trial reset")
	run := seed.Runs[seed.RunID]
	run.ExecutableSHA256 = strings.Repeat("a", 64) // deliberately not the stage collector binary
	seed.Runs[seed.RunID] = run
	if err := ValidateFragileSeed(seed, op); err != nil {
		t.Fatal(err)
	}
	seedBytes, err := reportJSON(seed)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := Inspect("fake", b, seed.Device.Reader, seed.Device.Serial)
	if err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []func(*Report){
		func(s *Report) { s.Device.Serial++ },
		func(s *Report) { s.Device.Firmware += ".other" },
		func(s *Report) { r := s.Runs[s.RunID]; r.Protocol += "-other"; s.Runs[s.RunID] = r },
		func(s *Report) { s.Probes[lower] = s.Probes[upper] },
		func(s *Report) { delete(s.Probes[upper].Facts, "post_trial_reset") },
		func(s *Report) { s.Probes[upper].Observations[0].CommandHex = "" },
	} {
		bad, err := decodeReport(seedBytes)
		if err != nil {
			t.Fatal(err)
		}
		corrupt(bad)
		o.FragileSeed = bad
		if err := RunFragile(t.Context(), noCard{t}, stage, o); err == nil {
			t.Fatal("invalid seed authorized a new campaign")
		}
	}
	o.FragileSeed = seed
	path := filepath.Join(t.TempDir(), "stage.json")
	var trials []string
	o.Notice = func(s string) {
		if _, _, ok := FragileTrialID(s); ok {
			trials = append(trials, s)
		}
	}
	o.Checkpoint = func(r *Report) error {
		if len(r.Runs) != 1 || r.Runs[r.RunID].FragileSeedSHA256 == "" {
			t.Fatal("missing bound seed on durable single-run stage")
		}
		if _, found := r.Probes[upper]; found {
			t.Fatal("stage copied seed evidence")
		}
		if r.ActiveProbe == fragilePostReset+lower {
			return stop
		}
		return SaveReport(path, r)
	}
	if err := RunFragile(t.Context(), b, stage, o); !errors.Is(err, stop) || !slices.Equal(trials, []string{lower}) {
		t.Fatalf("stage did not begin at lower control: trials %v, %v", trials, err)
	}
	stage, err = LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Checkpoint = func(*Report) error { return nil }
	modified, err := decodeReport(seedBytes)
	if err != nil {
		t.Fatal(err)
	}
	p := modified.Probes[upper]
	p.Detail += "changed" // still validates as a trial, but no longer the original seed
	modified.Probes[upper] = p
	for _, other := range []*Report{nil, modified} {
		o.FragileSeed = other
		if err := RunFragile(t.Context(), noCard{t}, stage, o); err == nil {
			t.Fatal("resumed without original seed")
		}
		if err := CleanupFragile(t.Context(), noCard{t}, stage, o); err == nil {
			t.Fatal("cleaned without original seed")
		}
	}
	o.FragileSeed = seed
	if err := CleanupFragile(t.Context(), b, stage, o); err != nil {
		t.Fatal(err)
	}
	if err := RunFragile(t.Context(), b, stage, o); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(trials, upper) || len(stage.Runs) != 1 || len(stage.Probes) < 2 {
		t.Fatal("seed trial repeated or new boundary evidence missing")
	}
	if _, err := CheckFragileOperation(stage, op); err == nil {
		t.Fatal("stage passed signoff without its seed")
	}
	if _, err := CheckFragileOperationWithSeed(stage, op, modified); err == nil {
		t.Fatal("post-run check accepted a substituted seed")
	}
	if _, err := CheckFragileOperationWithSeed(stage, op, seed); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*Report{{seed, stage}, {stage, seed}, {stage, modified}} {
		merged, err := MergeReports(pair[0], pair[1])
		if err != nil {
			t.Fatal(err)
		}
		lines, err := CheckFragileOperation(merged, op)
		if pair[1] == modified {
			if err == nil {
				t.Fatal("offline check credited a substituted seed")
			}
		} else if err != nil || !strings.Contains(strings.Join(lines, " "), "largest safe B=2805") {
			t.Fatalf("merged external seed: %v, %v", lines, err)
		}
	}
	after, err := reportJSON(seed)
	if err != nil || !bytes.Equal(seedBytes, after) {
		t.Fatal("stage or merge changed the original seed")
	}
}

func TestFragileSeedPrefixChain(t *testing.T) {
	const op = "delete"
	b, root, o := fragileSeedRoot(t)
	newStage := func() *Report {
		r, err := Inspect("fake", b, root.Device.Reader, root.Device.Serial)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	merge := func(a, b *Report) *Report {
		r, err := MergeReports(a, b)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	stage := newStage()
	o.FragileSeed = root
	stopFragileAfter(t, b, stage, o, 2812)
	if err := CleanupFragile(t.Context(), b, stage, o); err != nil {
		t.Fatal(err)
	}
	v1Digest, err := fragileSeedDigest(root)
	if err != nil || stage.Runs[stage.RunID].FragileSeedSHA256 != v1Digest {
		t.Fatalf("single-trial seed digest changed: %v", err)
	}
	prefix := merge(stage, root)
	if err := ValidateFragileSeed(prefix, op); err != nil || len(prefix.Probes) != 6 {
		t.Fatalf("six-trial prefix: %v", err)
	}
	for _, corrupt := range []func(*Report){
		func(r *Report) { delete(r.Probes, "G.fragile_delete.2250") },
		func(r *Report) { delete(r.Probes, "G.fragile_delete.3000") },
		func(r *Report) { delete(r.Probes["G.fragile_delete.1500"].Facts, "post_trial_reset") },
		func(r *Report) { x := r.Runs[stage.RunID]; x.Protocol += "changed"; r.Runs[stage.RunID] = x },
		func(r *Report) { x := r.Runs[stage.RunID]; x.FragileSeedSHA256 = ""; r.Runs[stage.RunID] = x },
		func(r *Report) { x := r.Runs[root.RunID]; x.StartedUTC += "changed"; r.Runs[root.RunID] = x },
		func(r *Report) { r.Probes["G.fragile_overwrite.3000"] = r.Probes["G.fragile_delete.3000"] },
		func(r *Report) { r.Runs["unused"] = r.Runs[root.RunID] },
	} {
		damaged := merge(stage, root)
		corrupt(damaged)
		if err := ValidateFragileSeed(damaged, op); err == nil {
			t.Fatal("accepted broken seed lineage or prefix")
		}
	}
	last := newStage()
	o.FragileSeed = prefix
	var trials []string
	o.Notice = func(s string) {
		if _, _, ok := FragileTrialID(s); ok {
			trials = append(trials, s)
		}
	}
	stopFragileAfter(t, b, last, o, 2718)
	if !slices.Equal(trials, []string{"G.fragile_delete.2718"}) {
		t.Fatalf("repeated or skipped a trial: %v", trials)
	}
	// This is still an on-path, independently valid prefix, but the new
	// stage pinned the complete raw evidence, including its latest run.
	changed := merge(root, stage)
	p := changed.Probes["G.fragile_delete.2812"]
	p.Detail += "changed"
	changed.Probes["G.fragile_delete.2812"] = p
	o.FragileSeed = changed
	if err := RunFragile(t.Context(), noCard{t}, last, o); err == nil {
		t.Fatal("resumed with altered predecessor stage")
	}
	// Different merge base, identical evidence. Resume without replaying
	// 2718; certify the finished arm in every order of the three reports.
	o.FragileSeed = merge(root, stage)
	if err := RunFragile(t.Context(), b, last, o); err != nil {
		t.Fatal(err)
	}
	if len(last.Runs) != 1 || len(trials) != len(last.Probes) {
		t.Fatal("continuation lost isolation or repeated a trial")
	}
	for id := range last.Probes {
		if _, overlap := prefix.Probes[id]; overlap {
			t.Fatalf("repeated seed width %s", id)
		}
	}
	want, err := CheckFragileOperationWithSeed(last, op, prefix)
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][3]*Report{{root, stage, last}, {root, last, stage}, {stage, root, last}, {stage, last, root}, {last, root, stage}, {last, stage, root}} {
		complete := merge(merge(order[0], order[1]), order[2])
		lines, err := CheckFragileOperation(complete, op)
		if err != nil || !slices.Equal(lines, want) {
			t.Fatalf("three-way merge check: %v, %v", lines, err)
		}
		if err := ValidateFragileSeed(complete, op); err == nil {
			t.Fatal("accepted an already complete arm as a new seed")
		}
	}
	if _, err := CheckFragileOperation(merge(last, changed), op); err == nil {
		t.Fatal("offline check credited a changed predecessor stage")
	}
}
