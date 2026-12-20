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

const partialFragileID = "G.fragile_overwrite.1"

// Stop after the second trigger. A prior, independently recovered 3000-byte
// trial is present; inferred post-trigger layout cannot certify the new trial.
func interruptFragile(t *testing.T) (smartcard.Backend, *Report, Options) {
	t.Helper()
	b, r, o := newFragileRun(t, fakeyk.Firmware437)
	stop := errors.New("interrupt before survivor reads")
	o.Checkpoint = func(r *Report) error {
		p := r.Probes[partialFragileID]
		if p.Facts["trigger_sw"] == "9000" && p.Facts["after_b"] == nil {
			return stop
		}
		return nil
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) || r.ActiveProbe != partialFragileID {
		t.Fatalf("expected partial trial, got %s, %v", r.ActiveProbe, err)
	}
	o.Checkpoint = func(*Report) error { return nil }
	o.FragileCommand = "piv-collect fragile -serial 87231 -out private.json"
	return b, r, o
}

type fragileReadFault struct{ smartcard.Backend }
type fragileReadFaultConn struct{ smartcard.Conn }

type fragileAbsentCard struct{ smartcard.Backend }

func (fragileAbsentCard) Connect(string, smartcard.ShareMode) (smartcard.Conn, error) {
	return nil, &smartcard.Error{Code: smartcard.SCardEReaderUnavailable}
}

func (b fragileReadFault) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := b.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return fragileReadFaultConn{c}, nil
}

func (c fragileReadFaultConn) Transmit(cmd []byte) ([]byte, error) {
	if bytes.Equal(cmd, idObjectCmd(fragileB)) {
		return nil, &smartcard.Error{Code: smartcard.SCardEReaderUnavailable}
	}
	return c.Conn.Transmit(cmd)
}

func TestFragileCleanupRequiresBothReadsAndRetries(t *testing.T) {
	b, r, o := interruptFragile(t)
	p := r.Probes[partialFragileID]
	p.Facts["resume_a"], p.Facts["resume_b"] = "replacement", "intact" // facts alone authorize nothing
	if err := CleanupFragile(t.Context(), noCard{t}, r, o); err == nil || !strings.Contains(err.Error(), "first run "+o.FragileCommand+" -resume for pinned") {
		t.Fatalf("missing pre-reset reads: %v", err)
	}
	if err := RunFragile(t.Context(), fragileAbsentCard{b}, r, o); err == nil {
		t.Fatal("expected missing reader on resume")
	}
	if err := CleanupFragile(t.Context(), noCard{t}, r, o); err == nil {
		t.Fatal("failed preflight authorized reset")
	}
	if err := RunFragile(t.Context(), fragileReadFault{b}, r, o); err == nil {
		t.Fatal("expected failed read of B")
	}
	p = r.Probes[partialFragileID]
	if p.Facts["resume_a"] != "replacement" || p.Facts["resume_b"] != "unknown" {
		t.Fatalf("failed resume: %v", p.Facts)
	}
	if err := CleanupFragile(t.Context(), noCard{t}, r, o); err == nil {
		t.Fatal("incomplete readback authorized reset")
	}
	if err := RunFragile(t.Context(), b, r, o); err == nil || !strings.Contains(err.Error(), "run "+o.FragileCommand+" -resume -cleanup-only for the final factory reset") ||
		!strings.Contains(err.Error(), "not signed off") {
		t.Fatalf("read-only retry: %v", err)
	}
	p = r.Probes[partialFragileID]
	attempts := p.Volatile["failed_resume_attempts"].([]any)
	if len(attempts) != 2 || attempts[0].(ProbeResult).Observations[0].PCSCCode != "0x80100017" || attempts[1].(ProbeResult).Facts["resume_b"] != "unknown" || p.Facts["resume_b"] != "intact" {
		t.Fatal("partial read or its successful retry was not preserved")
	}
	frames := slices.Clone(p.Observations)
	path := filepath.Join(t.TempDir(), "evidence.json")
	o.Checkpoint = func(r *Report) error { return SaveReport(path, r) }
	if err := CleanupFragile(t.Context(), b, r, o); err != nil {
		t.Fatal(err)
	}
	r, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	p = r.Probes[partialFragileID]
	if r.ActiveProbe != "" || r.Cleanup != "factory_reset" || len(r.Probes) != 2 || !slices.Equal(frames, p.Observations) || p.Volatile["failed_resume_attempts"] == nil || p.Status == "ok" {
		t.Fatal("final cleanup lost evidence or mislabeled the result")
	}
	if _, err := checkFragileTrial(r, fragileTrial{"overwrite", 3000}, r.Probes["G.fragile_overwrite.3000"]); err != nil {
		t.Fatalf("valid earlier trial lost: %v", err)
	}
	if _, err := CheckFragileEvidence(r); err == nil {
		t.Fatal("final cleanup certified an incomplete run")
	}
	if err := CleanupFragile(t.Context(), noCard{t}, r, o); err != nil {
		t.Fatalf("idempotent cleanup: %v", err)
	}
}

func TestFragileCleanupResetAndSaveFailures(t *testing.T) {
	b, r, o := interruptFragile(t)
	if err := RunFragile(t.Context(), b, r, o); err == nil {
		t.Fatal("fixture unexpectedly conclusive")
	}
	bad := o
	bad.ConfirmReset++
	if err := CleanupFragile(t.Context(), noCard{t}, r, bad); err == nil {
		t.Fatal("unapproved cleanup")
	}
	wrong := fakeyk.NewBackend(fakeyk.New(fakeyk.Firmware437, r.Device.Serial+1))
	if err := CleanupFragile(t.Context(), wrong, r, o); err == nil || r.ActiveProbe != partialFragileID {
		t.Fatalf("wrong device: %v, active %s", err, r.ActiveProbe)
	}
	bFault := &resetFault{Backend: b, resets: 1}
	stop := errors.New("disk full")
	o.Checkpoint = func(*Report) error { return stop }
	if err := CleanupFragile(t.Context(), bFault, r, o); !errors.Is(err, stop) || bFault.resets != 1 {
		t.Fatalf("reset despite failed save: %v", err)
	}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	o.Checkpoint = func(r *Report) error { return SaveReport(path, r) }
	if err := CleanupFragile(t.Context(), bFault, r, o); err == nil || bFault.resets != 2 || r.Cleanup != "unknown" || r.CleanupError == nil || r.CleanupError.PCSCCode != "0x80100017" {
		t.Fatalf("missing failed reset: %v", err)
	}
	r, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunFragile(t.Context(), noCard{t}, r, o); err == nil {
		t.Fatal("ordinary fragile resume continued a final cleanup")
	}
	o.Checkpoint = func(r *Report) error {
		if r.Cleanup == "factory_reset" {
			return stop
		}
		return SaveReport(path, r)
	}
	if err := CleanupFragile(t.Context(), bFault, r, o); !errors.Is(err, stop) || bFault.resets != 3 || r.Cleanup == "factory_reset" {
		t.Fatalf("uncommitted final save: %v", err)
	}
	r, err = LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Checkpoint = func(r *Report) error { return SaveReport(path, r) }
	if err := CleanupFragile(t.Context(), bFault, r, o); err != nil || r.ActiveProbe != "" || r.Cleanup != "factory_reset" || r.CleanupError != nil {
		t.Fatalf("cleanup retry: %v", err)
	}
	f := r.Probes[partialFragileID].Facts
	code, ok := fragileCodeFact(f["post_trial_reset_first_pcsc_code"])
	if f["post_trial_reset_first_failure"] != "failed_transport" || !ok || code != smartcard.SCardEReaderUnavailable || f["post_trial_reset"] != "succeeded_on_resume" {
		t.Fatalf("reset retry lost first failure: %v", f)
	}
	public := RedactReport(RedactReport(r)).Probes[partialFragileID]
	if public.Facts["post_trial_reset_first_pcsc_code"] != smartcard.SCardEReaderUnavailable || public.Facts["post_trial_reset"] != "succeeded_on_resume" || public.Facts["outcome"] != "unknown" {
		t.Fatalf("public partial report lost reset history or credited a measurement: %v", public.Facts)
	}
}

func TestFragilePostCrashResetFailureSurvivesResume(t *testing.T) {
	b, r, o := newFragileRun(t, fakeyk.Firmware437)
	const id = "G.fragile_overwrite.3000"
	stop := errors.New("stop before post-crash reset")
	o.Checkpoint = func(r *Report) error {
		if r.ActiveProbe == fragilePostReset+id {
			return stop
		}
		return nil
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	o.Checkpoint = func(r *Report) error { return SaveReport(path, r) }
	if err := RunFragile(t.Context(), &resetFault{Backend: b, resets: 1}, r, o); err == nil || r.Cleanup != "unknown" || r.Probes[id].Facts["post_trial_reset"] != "failed" {
		t.Fatalf("lost post-crash reset error: %v", err)
	}
	r, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Checkpoint = func(*Report) error { return nil }
	if err := RunFragile(t.Context(), b, r, o); err != nil {
		t.Fatal(err)
	}
	f := r.Probes[id].Facts
	code, ok := fragileCodeFact(f["post_trial_reset_first_pcsc_code"])
	if !ok || code != smartcard.SCardEReaderUnavailable || f["post_trial_reset"] != "succeeded_on_resume" {
		t.Fatal(f)
	}
	if _, err := CheckFragileEvidence(r); err != nil {
		t.Fatal(err)
	}
}

func TestFragileValidRecoveryAfterTransientReadFailure(t *testing.T) {
	b, r, o := newFragileRun(t, fakeyk.Firmware437)
	const id = "G.fragile_overwrite.3000"
	stop := errors.New("stop after recording old handle and before reconnect")
	o.Checkpoint = func(r *Report) error {
		obs := r.Probes[id].Observations
		if len(obs) != 0 && obs[len(obs)-1].Step == "close_old" {
			return stop
		}
		return nil
	}
	if err := RunFragile(t.Context(), b, r, o); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "interrupted.json")
	o.Checkpoint = func(r *Report) error { return SaveReport(path, r) }
	if err := RunFragile(t.Context(), fragileReadFault{b}, r, o); err == nil || r.Probes[id].Facts["resume_b"] != "unknown" {
		t.Fatalf("missing failed first read: %v", err)
	}
	r, err := LoadReport(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Checkpoint = func(*Report) error { return nil }
	if err := RunFragile(t.Context(), b, r, o); err != nil {
		t.Fatal(err)
	}
	p := r.Probes[id]
	if p.Facts["recovery"] != "on_resume" || p.Facts["resume_b"] != "intact" || p.Volatile["failed_resume_attempts"] == nil {
		t.Fatalf("missing successful retry or its history: %v", p.Facts)
	}
	if _, err := CheckFragileEvidence(r); err != nil {
		t.Fatal(err)
	}
}
