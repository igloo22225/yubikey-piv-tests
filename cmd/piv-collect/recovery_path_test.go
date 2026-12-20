//go:build linux || darwin

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

const recoveryTrial = "G.fragile_overwrite.3000"

func lockedRecoveryFixture(t *testing.T) (path, marker string, r *collect.Report) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	r = collect.NewReport("hardware", collect.DeviceInfo{Serial: 42, Reader: "fixture", Firmware: "5.4.3"})
	r.ActiveProbe, r.Cleanup = "G.fragile_baseline", "reset_pending"
	unlock, err := lockResource("serial:" + strconv.FormatUint(uint64(r.Device.Serial), 10))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unlock)
	marker, err = recoveryMarkerPath(r.Device.Serial)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(t.TempDir(), "private.json"), marker, r
}

func TestRecoveryPathPending(t *testing.T) {
	path, marker, r := lockedRecoveryFixture(t)
	serial := r.Device.Serial
	other := filepath.Join(filepath.Dir(path), "second.json")
	// A crash after the initial durable checkpoint but before marker
	// publication cannot have started a destructive command. Resume can retry.
	if err := collect.SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(serial, "run", other, false); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(serial, "fragile", path, true); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(filepath.Dir(path), alias); err != nil {
		t.Fatal(err)
	}
	aliasPath := filepath.Join(alias, filepath.Base(path))
	if err := saveFragileCheckpoint(aliasPath, r); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(marker)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected private marker, got %v, %v", info, err)
	}
	for _, output := range []string{path, aliasPath} {
		if err := guardRecoveryPath(serial, "fragile", output, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		command, output string
		resume          bool
	}{
		{"run", other, false}, {"run", path, true}, {"fragile", other, false},
		{"fragile", path, false}, {"fragile", other, true},
	} {
		if err := guardRecoveryPath(serial, tc.command, tc.output, tc.resume); err == nil {
			t.Errorf("allowed %+v during recovery", tc)
		}
	}
	leaf := filepath.Join(t.TempDir(), "leaf")
	if err := os.Symlink(path, leaf); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(serial, "fragile", leaf, true); err == nil {
		t.Error("accepted a symlink at the filename")
	}
	// The CLI loads the raw path. A symlink followed by '..' must not
	// authorize some other copy that merely has the right lexical path.
	cross := filepath.Join(filepath.Dir(path), "cross")
	if err := os.Symlink(t.TempDir(), cross); err != nil {
		t.Fatal(err)
	}
	ambiguous := cross + "/../" + filepath.Base(path)
	if err := guardRecoveryPath(serial, "fragile", ambiguous, true); err == nil {
		t.Fatal("accepted '..' across a symlink into another directory")
	}
	if err := saveFragileCheckpoint(other, r); err == nil {
		t.Fatal("registered a second output for the same serial")
	}
	if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second output touched: %v", err)
	}
	unlock, err := lockResource("serial:43")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := guardRecoveryPath(43, "run", other, false); err != nil {
		t.Fatalf("unrelated serial blocked: %v", err)
	}
}

func TestRecoveryCheckpointSaveOrdering(t *testing.T) {
	path, marker, r := lockedRecoveryFixture(t)
	if err := saveFragileCheckpoint(marker, r); err == nil {
		t.Fatal("accepted output in the lock directory")
	}
	r.Source = "fake"
	if err := saveFragileCheckpoint(path, r); err == nil {
		t.Fatal("accepted a fake checkpoint")
	}
	r.Source = "hardware"
	r.Probes[recoveryTrial] = collect.ProbeResult{} // invalid: no status
	if err := saveFragileCheckpoint(path, r); err == nil {
		t.Fatal("invalid initial checkpoint was accepted")
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker published before initial report: %v", err)
	}
	r.Probes[recoveryTrial] = collect.ProbeResult{Status: "interrupted"}
	r.ActiveProbe = recoveryTrial
	if err := saveFragileCheckpoint(path, r); err != nil {
		t.Fatal(err)
	}
	// Even a factory_reset label doesn't release a still-active trial.
	r.Cleanup = "factory_reset"
	if err := saveFragileCheckpoint(path, r); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(r.Device.Serial, "run", path, true); err == nil {
		t.Fatal("released an active checkpoint")
	}
	r.ActiveProbe, r.Cleanup = "", "unknown"
	r.CleanupError = &collect.Observation{Step: "reset", Failure: "failed_transport"}
	if err := saveFragileCheckpoint(path, r); err != nil {
		t.Fatal(err)
	}
	r.Cleanup = "factory_reset" // SaveReport rejects the stale error.
	if err := saveFragileCheckpoint(path, r); err == nil {
		t.Fatal("invalid final checkpoint was accepted")
	}
	if err := guardRecoveryPath(r.Device.Serial, "run", path, true); err == nil {
		t.Fatal("released recovery after a failed final save")
	}
	r.CleanupError = nil
	// Explicit cleanup can succeed with an inconclusive trial in the report.
	if err := saveFragileCheckpoint(path, r); err != nil {
		t.Fatal(err)
	}
	got, err := collect.LoadReport(path)
	if err != nil || !recoveryFinished(got) || got.Probes[recoveryTrial].Status != "interrupted" {
		t.Fatalf("partial clean checkpoint was not saved: %v, %v", got, err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker after final save: %v", err)
	}
}

func TestRecoveryMarkerPublicationFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can create files in a read-only directory")
	}
	path, marker, r := lockedRecoveryFixture(t)
	dir := filepath.Dir(marker)
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	if err := saveFragileCheckpoint(path, r); err == nil {
		t.Fatal("checkpoint callback authorized hardware without publishing the marker")
	}
	got, err := collect.LoadReport(path)
	if err != nil || got.RunID != r.RunID || got.ActiveProbe != r.ActiveProbe {
		t.Fatalf("missing resumable initial checkpoint: %v, %v", got, err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveFragileCheckpoint(path, got); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(r.Device.Serial, "run", path, true); err == nil {
		t.Fatal("retry succeeded without enforcing the marker")
	}
}

func TestRecoveryGuardVerifiesStaleMarker(t *testing.T) {
	path, marker, r := lockedRecoveryFixture(t)
	serial := r.Device.Serial
	if err := saveFragileCheckpoint(path, r); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(serial, "run", path, false); err == nil {
		t.Fatal("missing checkpoint released marker")
	}
	r.ActiveProbe, r.Cleanup = "", "factory_reset"
	r.Probes[recoveryTrial] = collect.ProbeResult{Status: "interrupted"}
	for _, tc := range []struct {
		name   string
		modify func(*collect.Report)
	}{
		{"serial", func(w *collect.Report) { w.Device.Serial++ }},
		{"other run", func(w *collect.Report) {
			w.RunID = "other"
			w.Runs = map[string]collect.RunInfo{"other": r.Runs[r.RunID]}
		}},
		{"ordinary", func(w *collect.Report) { w.Probes = map[string]collect.ProbeResult{"A.version_serial": {Status: "ok"}} }},
		{"mixed", func(w *collect.Report) {
			w.Probes = map[string]collect.ProbeResult{recoveryTrial: {Status: "error"}, "A.version_serial": {Status: "ok"}}
		}},
		{"redacted", func(w *collect.Report) { w.Redacted = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrong := *r
			tc.modify(&wrong)
			if err := collect.SaveReport(path, &wrong); err != nil {
				t.Fatal(err)
			}
			if err := guardRecoveryPath(serial, "fragile", path, true); err == nil {
				t.Fatal("allowed resume of a replacement checkpoint")
			}
			if err := guardRecoveryPath(serial, "run", path, false); err == nil {
				t.Fatal("replacement checkpoint released marker")
			}
		})
	}
	// Process died after the real final save but before marker removal.
	if err := collect.SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(serial, "run", filepath.Join(t.TempDir(), "new"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clean durable checkpoint did not release stale marker: %v", err)
	}
}

func TestRecoveryMarkerDamageFailsClosed(t *testing.T) {
	path, name, r := lockedRecoveryFixture(t)
	if err := saveFragileCheckpoint(path, r); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{nil, original[:len(original)-1], bytes.Replace(original, []byte(r.RunID), []byte("other"), 1)} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := guardRecoveryPath(r.Device.Serial, "run", path, true); err == nil {
			t.Fatal("corrupt marker admitted ordinary run")
		}
		if err := saveFragileCheckpoint(path, r); err == nil {
			t.Fatal("save overwrote a corrupt marker")
		}
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), name); err != nil {
		t.Fatal(err)
	}
	if err := guardRecoveryPath(r.Device.Serial, "run", path, false); err == nil {
		t.Fatal("dangling marker link was mistaken for no marker")
	}
}
