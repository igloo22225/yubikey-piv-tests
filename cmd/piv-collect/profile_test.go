package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

// Exercise the entry points a collection operator actually uses, including
// the encode/decode boundary (numbers in loaded facts are json.Number).
func TestProfileSupplementCLI(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	full := filepath.Join(dir, "fixtures.json")
	public := filepath.Join(dir, "public.json")
	run := func(args ...string) {
		t.Helper()
		var log bytes.Buffer
		if err := dispatch(t.Context(), args, strings.NewReader(""), io.Discard, &log); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, &log)
		}
	}
	run("run", "-fake", "5.7.4-fips", "-only", "P", "-transcript", "-out", full)
	r, err := collect.LoadReport(full)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Probes) != len(collect.ProfileProbes()) || r.Cleanup != "factory_reset" || r.ActiveProbe != "" {
		t.Fatalf("incomplete profile fixture: %d, %q %q", len(r.Probes), r.Cleanup, r.ActiveProbe)
	}
	// This firmware models every group-P fixture, so none may be a model gap.
	for id, result := range r.Probes {
		if err := collect.CheckProfileEvidence(id, result); err != nil {
			t.Errorf("%s after serialization: %v", id, err)
		} else {
			truncated := result
			truncated.Observations = truncated.Observations[:1]
			if collect.CheckProfileEvidence(id, truncated) == nil {
				t.Errorf("%s accepted the facts without the measurement", id)
			}
		}
	}
	run("redact", "-out", public, full)
	redacted, err := collect.LoadReport(public)
	if err != nil {
		t.Fatal(err)
	}
	if !redacted.Redacted || redacted.Device.Serial != 0 || len(redacted.Probes) != len(r.Probes) {
		t.Fatal("supplement export lost probe IDs or retained device identity")
	}
	for id, result := range redacted.Probes {
		if result.Status == "ok" && len(result.Facts) == 0 {
			t.Errorf("%s lost all profile facts on export", id)
		}
		for _, o := range result.Observations {
			if o.CommandHex != "" || o.ResponseHex != "" {
				t.Fatalf("%s exported private wire data", id)
			}
		}
	}
	err = dispatch(t.Context(), []string{"check", "-serial", "12345678", full}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "private hardware report") {
		t.Errorf("check accepted fake provenance: %v", err)
	}
}
