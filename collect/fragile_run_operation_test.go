package collect

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
)

func TestFragileIndependentOperationSearches(t *testing.T) {
	b, first, o := newFragileRun(t, fakeyk.Firmware437)
	var arms []*Report
	for _, op := range []string{"delete", "overwrite"} {
		r, err := Inspect("fake", b, first.Device.Reader, first.Device.Serial)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), op+".json")
		o.FragileOperation = op
		o.Checkpoint = func(r *Report) error { return SaveReport(path, r) }
		if err := RunFragile(t.Context(), b, r, o); err != nil {
			t.Fatal(err)
		}
		r, err = LoadReport(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := RunFragile(t.Context(), noCard{t}, r, o); err != nil {
			t.Fatalf("%s: completed resume: %v", op, err)
		}
		lines, err := CheckFragileOperation(r, op)
		if err != nil || len(lines) != 1 || !strings.Contains(lines[0], op+": largest safe B=2805 bytes, first failing B=2806") {
			t.Fatalf("%s: %v, %v", op, lines, err)
		}
		for id := range r.Probes {
			if got, _, ok := FragileTrialID(id); !ok || got != op {
				t.Fatalf("%s campaign ran %s", op, id)
			}
		}
		if _, err := CheckFragileEvidence(r); err == nil {
			t.Fatalf("%s alone passed combined signoff", op)
		}
		arms = append(arms, r)
	}
	// A report made by the original combined scheduler supplies the reference
	// summary; neither the execution order nor the base run of a merge matters.
	o.FragileOperation = ""
	o.Checkpoint = func(*Report) error { return nil }
	if err := RunFragile(t.Context(), b, first, o); err != nil {
		t.Fatal(err)
	}
	want, err := CheckFragileEvidence(first)
	if err != nil || !strings.Contains(strings.Join(want, "\n"), "fragileObject=2805 for tested layout") {
		t.Fatalf("combined boundary search: %v, %v", want, err)
	}
	for i, base := range arms {
		merged, err := MergeReports(base, arms[1-i])
		if err != nil {
			t.Fatal(err)
		}
		lines, err := CheckFragileEvidence(merged)
		if err != nil || len(merged.Runs) != 2 || !slices.Equal(lines, want) {
			t.Fatalf("merged independent boundary searches: %v, %v", lines, err)
		}
		// Imported probes must be bound to their own run, even when the
		// enclosing report's base run selected the other operation.
		id := "G.fragile_delete.3000"
		p := merged.Probes[id]
		p.RunIDs = []string{arms[1].RunID} // overwrite
		merged.Probes[id] = p
		if _, err := CheckFragileEvidence(merged); err == nil {
			t.Fatal("accepted trial attributed to the wrong campaign")
		}
	}
}

func TestFragileOperationPinnedAtFirstBaseline(t *testing.T) {
	b, r, o := newFragileRun(t, fakeyk.Firmware571)
	path := filepath.Join(t.TempDir(), "delete.json")
	stop := errors.New("stop before trial")
	o.FragileOperation = "delete"
	o.Checkpoint = func(r *Report) error {
		if r.ActiveProbe != fragileBaseline {
			return stop
		}
		return SaveReport(path, r)
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	r, err := LoadReport(path)
	if err != nil || r.ActiveProbe != fragileBaseline || len(r.Probes) != 0 {
		t.Fatalf("missing initial checkpoint: %v", err)
	}
	for _, wrong := range []string{"overwrite", "", "other"} {
		o.FragileOperation = wrong
		if err := RunFragile(t.Context(), noCard{t}, r, o); err == nil {
			t.Fatalf("resumed first baseline with %q", wrong)
		}
	}
	o.FragileOperation = "delete"
	o.Checkpoint = func(*Report) error { return nil }
	if err := RunFragile(t.Context(), b, r, o); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckFragileOperation(r, "delete"); err != nil {
		t.Fatal(err)
	}
}

func TestFragileInconclusiveArmCleanupAndSeparateRun(t *testing.T) {
	for _, op := range []string{"delete", "overwrite"} {
		t.Run(op, func(t *testing.T) {
			b, r, o := newFragileRun(t, fakeyk.Firmware571)
			id := (fragileTrial{op, fragileCeiling}).id()
			stop := errors.New("stop immediately after trigger response")
			o.FragileOperation = op
			o.Checkpoint = func(r *Report) error {
				if r.Probes[id].Facts["trigger_sw"] == "9000" {
					return stop
				}
				return nil
			}
			if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) {
				t.Fatal(err)
			}
			o.Checkpoint = func(*Report) error { return nil }
			other := "delete"
			if op == "delete" {
				other = "overwrite"
			}
			wrong := o
			wrong.FragileOperation = other
			if err := RunFragile(t.Context(), noCard{t}, r, wrong); err == nil {
				t.Fatal("switched an unfinished checkpoint to a fresh operation")
			}
			if err := RunFragile(t.Context(), b, r, o); err == nil || !strings.Contains(err.Error(), "-cleanup-only") {
				t.Fatalf("expected inconclusive read-only resume: %v", err)
			}
			if err := CleanupFragile(t.Context(), noCard{t}, r, wrong); err == nil {
				t.Fatal("wrong operation authorized cleanup")
			}
			if err := CleanupFragile(t.Context(), b, r, o); err != nil {
				t.Fatal(err)
			}
			fresh, err := Inspect("fake", b, r.Device.Reader, r.Device.Serial)
			if err != nil {
				t.Fatal(err)
			}
			if err := RunFragile(t.Context(), b, fresh, wrong); err != nil {
				t.Fatal(err)
			}
			merged, err := MergeReports(r, fresh)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := CheckFragileOperation(merged, other); err != nil {
				t.Fatalf("independently completed %s: %v", other, err)
			}
			for _, incomplete := range []string{op, ""} {
				if _, err := CheckFragileOperation(merged, incomplete); err == nil {
					t.Fatalf("inconclusive %s trial passed %q check", op, incomplete)
				}
			}
		})
	}
}
