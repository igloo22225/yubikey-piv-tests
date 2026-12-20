package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

// A marker is immutable for the duration of a run. Bind the run ID as well
// as the path: a clean report from a different run cannot release it.
type recoveryMarker struct {
	Serial uint32 `json:"serial"`
	RunID  string `json:"run_id"`
	Output []byte `json:"output"` // Unix filenames need not be UTF-8
}

// stateDir holds the collector's locks and recovery markers. A pending
// recovery must outlive cache cleanup, so this is durable application state.
func stateDir() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "piv-collect"), nil
	}
	if runtime.GOOS == "linux" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".local", "state", "piv-collect"), nil
	}
	config, err := os.UserConfigDir() // macOS: ~/Library/Application Support
	if err != nil {
		return "", err
	}
	return filepath.Join(config, "piv-collect"), nil
}

func recoveryMarkerPath(serial uint32) (string, error) {
	if serial == 0 {
		return "", errors.New("recovery marker requires a hardware serial")
	}
	root, err := stateDir()
	if err != nil {
		return "", err
	}
	// lockResource creates these private directories before taking the flock.
	dir := filepath.Join(root, "locks")
	for _, path := range []string{root, dir} {
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return "", fmt.Errorf("recovery state requires a private directory: %q", path)
		}
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("recovery-%d", serial)), nil
}

// Match reserveOutput: resolve symlinks in the parent, never follow a
// symlink at the filename (including one installed since the original run).
func recoveryOutput(path, marker string) (string, error) {
	if path == "" {
		return "", errors.New("missing recovery output path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	// Abs cleans '..' lexically, whereas LoadReport opens the original
	// spelling. If '..' crossed a symlink these can be different reports.
	if strings.Contains(path, ".."+string(filepath.Separator)) {
		rawDir, _ := filepath.Split(path)
		actual, err := os.Stat(rawDir)
		if err != nil {
			return "", err
		}
		reserved, err := os.Stat(dir)
		if err != nil {
			return "", err
		}
		if !os.SameFile(actual, reserved) {
			return "", fmt.Errorf("checkpoint %q resolves outside its reserved directory", path)
		}
	}
	if dir == filepath.Dir(marker) {
		return "", errors.New("checkpoint cannot replace a collector lock or recovery marker")
	}
	name := filepath.Join(dir, filepath.Base(abs))
	info, err := os.Lstat(name)
	if err == nil && !info.Mode().IsRegular() {
		return "", fmt.Errorf("checkpoint %q is not a regular file", name)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return name, nil
}

func readRecoveryMarker(name string, serial uint32) (*recoveryMarker, error) {
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("recovery marker %q is not a private regular file", name)
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var m recoveryMarker
	if len(data) >= sha256.Size {
		payload := data[sha256.Size:]
		sum := sha256.Sum256(payload)
		if bytes.Equal(sum[:], data[:sha256.Size]) && json.Unmarshal(payload, &m, json.RejectUnknownMembers(true)) == nil &&
			m.Serial == serial && m.RunID != "" && filepath.IsAbs(string(m.Output)) {
			return &m, nil
		}
	}
	return nil, fmt.Errorf("invalid recovery marker %q for serial %d", name, serial)
}

func syncRecoveryDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func writeRecoveryMarker(name string, m recoveryMarker) error {
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	dir := filepath.Dir(name)
	f, err := os.CreateTemp(dir, ".recovery-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	sum := sha256.Sum256(payload)
	if _, err = f.Write(append(sum[:], payload...)); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	// lockResource may just have created the state hierarchy with MkdirAll.
	// Make the new directory entries durable. The user's home already exists;
	// there's no need to open its potentially unlistable parent (/home).
	home, err := os.UserHomeDir()
	if err == nil {
		home, _ = filepath.EvalSymlinks(home)
	}
	for d := filepath.Dir(dir); ; d = filepath.Dir(d) {
		if err := syncRecoveryDir(d); err != nil {
			return err
		}
		if d == home || d == filepath.Dir(d) {
			break
		}
	}
	if err := os.Rename(f.Name(), name); err != nil {
		return err
	}
	return syncRecoveryDir(dir)
}

func removeRecoveryMarker(name string) error {
	if err := os.Remove(name); err != nil {
		return err
	}
	return syncRecoveryDir(filepath.Dir(name))
}

func isolatedHardwareReport(r *collect.Report, serial uint32) bool {
	if !collect.IsFragileCheckpoint(r) || r.Source != "hardware" || r.Redacted || r.Device.Serial != serial || len(r.Runs) != 1 {
		return false
	}
	for id := range r.Probes {
		if _, _, ok := collect.FragileTrialID(id); !ok {
			return false
		}
	}
	return true
}

func recoveryFinished(r *collect.Report) bool {
	return r.Cleanup == "factory_reset" && r.ActiveProbe == "" && r.CleanupError == nil
}

// guardRecoveryPath is a hardware-only preflight under the serial flock, before
// approval or opening the device. Older binaries, other users or hosts, and
// other tools do not observe this per-user guard. There is no force option.
func guardRecoveryPath(serial uint32, command, output string, resume bool) error {
	name, err := recoveryMarkerPath(serial)
	if err != nil {
		return err
	}
	requested, err := recoveryOutput(output, name)
	if err != nil {
		return err
	}
	m, err := readRecoveryMarker(name, serial)
	if err != nil || m == nil {
		return err
	}
	checkpoint, err := recoveryOutput(string(m.Output), name)
	if err != nil {
		return err
	}
	if checkpoint != string(m.Output) {
		return fmt.Errorf("recovery checkpoint path changed: %q", m.Output)
	}
	r, err := collect.LoadReport(checkpoint)
	if err != nil {
		return fmt.Errorf("cannot verify recovery checkpoint: %w", err)
	}
	if !isolatedHardwareReport(r, serial) || r.RunID != m.RunID {
		return fmt.Errorf("%q does not match the isolated recovery run for serial %d", checkpoint, serial)
	}
	if recoveryFinished(r) {
		// The final rename may have succeeded before SaveReport's directory
		// sync, or the process may have died before removing the marker.
		if err := syncRecoveryDir(filepath.Dir(checkpoint)); err != nil {
			return err
		}
		return removeRecoveryMarker(name)
	}
	if command != "fragile" || !resume || requested != checkpoint {
		return fmt.Errorf("pending isolated recovery for serial %d at %q; add -resume to the original fragile command, retaining -operation and -seed if used", serial, checkpoint)
	}
	return nil
}

// saveFragileCheckpoint is the hardware fragile runner's checkpoint callback,
// under the serial flock. The runner waits for success before each destructive
// operation. A crash between the initial SaveReport and marker publication
// therefore leaves a resumable checkpoint but no unrecorded hardware change.
func saveFragileCheckpoint(path string, r *collect.Report) error {
	if r == nil || !isolatedHardwareReport(r, r.Device.Serial) {
		return errors.New("recovery checkpoint requires a private isolated hardware run")
	}
	serial := r.Device.Serial
	name, err := recoveryMarkerPath(serial)
	if err != nil {
		return err
	}
	output, err := recoveryOutput(path, name)
	if err != nil {
		return err
	}
	m, err := readRecoveryMarker(name, serial)
	if err != nil {
		return err
	}
	if m != nil && (string(m.Output) != output || m.RunID != r.RunID) {
		return fmt.Errorf("serial %d already has an isolated recovery checkpoint at %q", serial, m.Output)
	}
	if err := collect.SaveReport(output, r); err != nil {
		return err
	}
	if recoveryFinished(r) {
		if m != nil {
			return removeRecoveryMarker(name)
		}
		return nil
	}
	if m == nil {
		return writeRecoveryMarker(name, recoveryMarker{Serial: serial, RunID: r.RunID, Output: []byte(output)})
	}
	// A retry can see an intact marker whose rename was not yet synced.
	return syncRecoveryDir(filepath.Dir(name))
}
