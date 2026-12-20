package main

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/collect"
)

func TestApprovalNamesOperationAndSerial(t *testing.T) {
	for _, tc := range []struct {
		action, flag, line string
		accepted           bool
	}{
		{"RESET", "", "RESET 42\n", true}, {"RESET", "", "RESET 41\n", false}, {"RESET", "", "yes\n", false}, {"RESET", "", "", false},
		{"RESET", "42", "", true}, {"RESET", "41", "RESET 42\n", false},
		{"FRAGILE", "", "FRAGILE 42\n", true}, {"FRAGILE", "", "RESET 42\n", false}, {"FRAGILE", "", "FRAGILE 41\n", false},
	} {
		err := approveOperation(t.Context(), 42, tc.flag, tc.action, strings.NewReader(tc.line), io.Discard)
		if (err == nil) != tc.accepted {
			t.Errorf("%s flag=%q line=%q: %v", tc.action, tc.flag, tc.line, err)
		}
	}
}

func TestFragileCommandIsShellQuoted(t *testing.T) {
	got := shellJoin([]string{"piv-collect", "fragile", "-out", "my dir/it's.json", "-seed", ""})
	if want := `piv-collect fragile -out 'my dir/it'\''s.json' -seed ''`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestApprovalCanceledWithStdinOpen(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := approve(ctx, 42, "", r, io.Discard); err != context.Canceled {
		t.Fatalf("wanted cancellation, got %v", err)
	}
}

func TestCLIResumePendingWithoutInput(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	path := filepath.Join(t.TempDir(), "report.json")
	args := []string{"run", "-fake", "6.0.0-beta.1", "-out", path, "-only", "A.version_serial"}
	var log bytes.Buffer
	run := func(args []string) error {
		return dispatch(context.Background(), args, strings.NewReader(""), io.Discard, &log)
	}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	if err := run(args); err == nil {
		t.Fatal("overwrote existing checkpoint")
	}
	r, err := collect.LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.Device.Firmware != "6.0.0-beta.1" {
		t.Fatalf("lost qualifier: %v", r.Device)
	}
	r.Cleanup = "reset_pending"
	r.ActiveProbe = "baseline"
	if err := collect.SaveReport(path, r); err != nil {
		t.Fatal(err)
	}
	if err := run(append(args, "-resume")); err != nil {
		t.Fatal(err)
	}
	next, err := collect.LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if next.Cleanup != "factory_reset" || next.ActiveProbe != "" || next.RunID != r.RunID {
		t.Fatalf("bad resume cleanup=%s active=%q", next.Cleanup, next.ActiveProbe)
	}
}

func TestTranscriptResumeRefusesRetainedSummaryOnlyEvidence(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	file := filepath.Join(t.TempDir(), "ordinary.json")
	call := func(flags ...string) error {
		return dispatch(t.Context(), append([]string{"run", "-fake", "5.4.3-fips", "-out", file}, flags...), strings.NewReader(""), io.Discard, io.Discard)
	}
	if err := call("-transcript=false", "-only", "A.version_serial"); err != nil {
		t.Fatal(err)
	}
	if err := call("-resume", "-transcript", "-only", "A.attestation_certificate"); err == nil || !strings.Contains(err.Error(), "terminal A.version_serial") {
		t.Fatalf("uncheckable retained result: %v", err)
	}
	r, err := collect.LoadReport(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Probes) != 1 || r.Cleanup != "factory_reset" {
		t.Fatal("rejected resume changed checkpoint")
	}
	if err := call("-resume", "-transcript=false", "-only", "A.attestation_certificate"); err != nil {
		t.Fatal(err)
	}
}
