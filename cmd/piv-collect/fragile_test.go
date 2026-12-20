package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

func TestIsolatedCLI(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	private := filepath.Join(dir, "isolated.json")
	public := filepath.Join(dir, "public.json")
	var log bytes.Buffer
	call := func(args ...string) error {
		log.Reset()
		return dispatch(t.Context(), args, strings.NewReader(""), io.Discard, &log)
	}
	for _, args := range [][]string{
		{"run", "-fake", "5.4.3-fips", "-only", "G.fragile_overwrite.3000", "-out", private},
		{"fragile", "-fake", "5.4.3-fips", "-only", "P", "-out", private},
		{"fragile", "-fake", "5.4.3-fips", "-transcript=false", "-out", private},
		{"fragile", "-serial", "42", "-confirm-reset", "42", "-out", private},
		{"fragile", "-fake", "5.4.3-fips", "-cleanup-only", "-out", private},
	} {
		if err := call(args...); err == nil {
			t.Fatalf("unexpectedly accepted %v", args)
		}
	}
	if err := call("fragile", "-fake", "5.4.3-fips", "-out", private); err != nil {
		t.Fatalf("isolated fixture: %v\n%s", err, &log)
	}
	r, err := collect.LoadReport(private)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Probes) != 2 || r.Cleanup != "factory_reset" || r.ActiveProbe != "" {
		t.Fatalf("clean 3000-byte trials should require only overwrite and delete; got %d probes, cleanup=%s, active=%s", len(r.Probes), r.Cleanup, r.ActiveProbe)
	}
	if err := call("run", "-fake", "5.4.3-fips", "-resume", "-out", private); err == nil || !strings.Contains(err.Error(), "phase") {
		t.Fatalf("ordinary resume accepted isolated checkpoint: %v", err)
	}
	for _, scope := range []string{"fragile", "upstream"} {
		if err := call("check", "-scope", scope, "-serial", "12345678", private); err == nil || !strings.Contains(err.Error(), "private hardware report") {
			t.Fatalf("%s: expected hardware requirement, got %v", scope, err)
		}
	}
	if err := call("redact", "-out", public, private); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"12345678", "command_hex", "response_hex", "executable_sha256", "reader\""} {
		if bytes.Contains(data, []byte(forbidden)) {
			t.Errorf("public export contains %q", forbidden)
		}
	}
	export, err := collect.LoadReport(public)
	if err != nil || !export.Redacted || len(export.Probes) != len(r.Probes) {
		t.Fatalf("G.3 trials lost across public round trip: %v", err)
	}
	ordinary := filepath.Join(dir, "functional.json")
	if err := call("run", "-fake", "5.4.3-fips", "-only", "A.version_serial", "-transcript", "-out", ordinary); err != nil {
		t.Fatal(err)
	}
	if err := call("fragile", "-fake", "5.4.3-fips", "-resume", "-out", ordinary); err == nil || !strings.Contains(err.Error(), "phase") {
		t.Fatalf("isolated resume accepted ordinary checkpoint: %v", err)
	}
	merged := filepath.Join(dir, "combined.json")
	if err := call("merge", "-out", merged, ordinary, private); err != nil {
		t.Fatal(err)
	}
	combined, err := collect.LoadReport(merged)
	if err != nil {
		t.Fatal(err)
	}
	if len(combined.Runs) != 2 || len(combined.Probes) != len(r.Probes)+1 {
		t.Fatalf("G.3 trials did not survive same-device merge: %d runs, %d probes", len(combined.Runs), len(combined.Probes))
	}
}
