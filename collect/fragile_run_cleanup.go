package collect

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// fragileResumeCommand is the exact command that resumes this checkpoint,
// built from the caller's complete invocation (serial, file, operation and
// seed). Library callers without one get a description, not a partial command.
func fragileResumeCommand(o Options) string {
	if o.FragileCommand == "" {
		return "the original fragile command with -resume"
	}
	return o.FragileCommand + " -resume"
}

// fragileCleanupHint names the explicit final-cleanup invocation. It only
// factory-resets the key and records that reset; it never signs off the
// inconclusive measurement.
func fragileCleanupHint(o Options) string {
	return fmt.Sprintf("run %s -cleanup-only for the final factory reset (cleanup only; the inconclusive measurement is not signed off)", fragileResumeCommand(o))
}

func authorizeFragile(b smartcard.Backend, r *Report, o Options) error {
	if b == nil || r == nil || r.Device.Serial == 0 || o.ConfirmReset != r.Device.Serial {
		return errors.New("explicit reset approval for this exact serial is required")
	}
	if len(o.Only) != 0 || o.Quick || o.Interactive || !o.Transcript || o.Checkpoint == nil {
		return errors.New("isolated fragile run requires a private transcript and checkpoint, with no selection or mode filters")
	}
	if err := ValidateFragileOperation(o.FragileOperation); err != nil {
		return err
	}
	if err := r.CheckDevice(r.Source, r.Device); err != nil {
		return err
	}
	if r.ActiveProbe != "" || r.Cleanup != "" || len(r.Probes) != 0 {
		operation := r.Runs[r.RunID].FragileOperation
		if operation != o.FragileOperation {
			if operation == "" {
				return errors.New("combined fragile checkpoint: resume without -operation")
			}
			return fmt.Errorf("fragile checkpoint operation mismatch: resume with -operation %s", operation)
		}
	}
	return nil
}

// A replug is not permission to switch devices, readers or transports. The
// guard rechecks identity again on the exclusive handle that issues PIV RESET.
func inspectFragile(b smartcard.Backend, r *Report) (smartcard.Backend, error) {
	b = guardForSource(r.Source, b, r.Device.Reader, r.Device.Serial)
	now, err := Inspect(r.Source, b, r.Device.Reader, r.Device.Serial)
	if err != nil {
		return nil, err
	}
	if err := r.CheckDevice(now.Source, now.Device); err != nil {
		return nil, err
	}
	oldRun, newRun := r.Runs[r.RunID], now.Runs[now.RunID]
	if oldRun.ATRHex != newRun.ATRHex || oldRun.Protocol != newRun.Protocol || oldRun.StackVersion != newRun.StackVersion {
		return nil, errors.New("transport changed since fragile checkpoint")
	}
	return b, nil
}

func fragileResumeStart(p ProbeResult) int {
	return slices.IndexFunc(p.Observations, func(o Observation) bool { return o.Step == "resume_pinned" })
}

// Replay the serial and both reads on the same admitted handle. A read of an
// absent or changed object is useful evidence; a timeout or a forged summary
// fact is not evidence that its contents were saved before cleanup.
func fragileSurvivorsRead(serial uint32, t fragileTrial, p ProbeResult) bool {
	start := fragileResumeStart(p)
	if start < 0 {
		return false
	}
	record := fragileRecord{remaining: p.Observations[start:]}
	if !record.event("resume_pinned") || !record.frames(func(s *Session) bool {
		id, err := fragileIdentity(s, "resume")
		if err != nil || id != serial {
			return false
		}
		a, b := fragileLayout(s, "resume", t.size)
		return a != "unknown" && b != "unknown" && a == p.Facts["resume_a"] && b == p.Facts["resume_b"]
	}) {
		return false
	}
	// A failed disconnect after both successful reads doesn't invalidate them.
	return len(record.remaining) == 0 || len(record.remaining) == 1 && record.remaining[0].Step == "close" && record.remaining[0].CommandHex == "" && record.remaining[0].Failure != ""
}

// Keep failed attempts in the private report while allowing the trial checker
// to replay the original trigger followed by one complete pinned readback.
// Never combine a successful read of A on one handle with B on another.
func archiveFragileRead(p ProbeResult, attempt ProbeResult) ProbeResult {
	p.Volatile = maps.Clone(p.Volatile)
	if p.Volatile == nil {
		p.Volatile = make(map[string]any)
	}
	const key = "failed_resume_attempts"
	prior, ok := p.Volatile[key].([]any)
	if !ok && p.Volatile[key] != nil {
		prior = []any{p.Volatile[key]} // retain any older representation verbatim
	}
	p.Volatile[key] = append(slices.Clip(prior), attempt)
	return p
}

func prepareFragileReadRetry(r *Report, o Options, t fragileTrial) (ProbeResult, error) {
	id := t.id()
	p := r.Probes[id]
	if p.Facts["resume_attempted"] == nil {
		return p, nil
	}
	start := fragileResumeStart(p)
	if start < 0 {
		return p, errors.New("invalid resume attempt: pinned readback transcript missing")
	}
	attempt := ProbeResult{Status: p.Status, Detail: p.Detail, Observations: slices.Clone(p.Observations[start:]), Facts: make(map[string]any)}
	prior := p
	p.Facts = maps.Clone(p.Facts)
	for _, k := range []string{"resume_attempted", "resume_a", "resume_b"} {
		if v, ok := p.Facts[k]; ok {
			attempt.Facts[k] = v
			delete(p.Facts, k)
		}
	}
	p.Observations = slices.Clip(p.Observations[:start])
	p = archiveFragileRead(p, attempt)
	r.Probes[id] = p
	if err := o.Checkpoint(r); err != nil {
		r.Probes[id] = prior
		return prior, err
	}
	return p, nil
}

const (
	fragileFinalCleanup = fragilePrefix + "cleanup:"
	fragilePostReset    = fragilePrefix + "reset:"
)

func fragileCleanupID(active string) (string, bool) {
	return strings.CutPrefix(active, fragileFinalCleanup)
}

// Return the trial whose evidence authorizes stopping now. Every earlier
// trial must be valid and on the scheduled path. At most the final trial may
// be inconclusive, including in an already factory-clean report.
func fragileCleanupTrial(r *Report, o Options) (string, error) {
	operation := o.FragileOperation
	id, retry := fragileCleanupID(r.ActiveProbe)
	if !retry {
		id, retry = strings.CutPrefix(r.ActiveProbe, fragilePostReset)
	}
	finished := r.ActiveProbe == "" && r.Cleanup == "factory_reset"
	switch {
	case finished:
		if len(r.Probes) == 0 {
			return "", errors.New("no isolated trial in checkpoint")
		}
		for key, p := range r.Probes {
			op, size, ok := FragileTrialID(key)
			if !ok {
				return "", errors.New("cleanup requires an isolated trial report")
			}
			if _, err := checkFragileTrial(r, fragileTrial{op, size}, p); err != nil {
				id = key
				break // validate every other trial below
			}
		}
	case retry:
		if id == "" || r.Cleanup != "reset_pending" && r.Cleanup != "unknown" {
			return "", errors.New("inconsistent final cleanup checkpoint")
		}
	case r.ActiveProbe != "" && r.Cleanup == "reset_pending" && r.CleanupError == nil:
		id = r.ActiveProbe
	default:
		return "", errors.New("no isolated trial awaiting final factory cleanup")
	}
	outcomes, err := fragileCampaignOutcomes(r, o, id)
	if err != nil {
		return "", err
	}
	next, _, err := nextFragileTrial(outcomes, operation)
	if err != nil || finished && id == "" {
		return id, err
	}
	if next.op == "" || next.id() != id {
		return "", errors.New("cleanup target does not match scheduled trial")
	}
	p := r.Probes[id]
	if _, err := checkFragileTrial(r, next, p); err != nil {
		if !fragileSurvivorsRead(r.Device.Serial, next, p) {
			return "", fmt.Errorf("%s: first run %s for pinned pre-reset reads of both objects; no reset attempted", id, fragileResumeCommand(o))
		}
		if finished && p.Facts["post_trial_reset"] != "succeeded_on_resume" {
			return "", errors.New("missing final cleanup confirmation for inconclusive trial")
		}
	}
	return id, nil
}

// CleanupFragile stops an isolated run after its pinned survivor evidence was
// saved. It records reset history without changing the trial verdict. An already
// confirmed factory reset is idempotent; an interrupted reset is retried only
// on an explicit cleanup-only invocation and fresh positive identification.
func CleanupFragile(ctx context.Context, b smartcard.Backend, r *Report, o Options) error {
	if err := authorizeFragile(b, r, o); err != nil {
		return err
	}
	id, err := fragileCleanupTrial(r, o)
	if err != nil {
		return err
	}
	if r.ActiveProbe == "" {
		return nil // validated previous success
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err = inspectFragile(b, r)
	if err != nil {
		return err
	}
	if err := resetFragile(ctx, b, r, o, fragileFinalCleanup+id, id, true); err != nil {
		return err
	}
	return finishFragileReset(r, o)
}

// Publish both the trial and the reset intent before consuming a retry. Keep
// the first observed reset failure on the trial even after a later invocation
// confirms cleanup. A process exit mid-reset supplies no error code.
func resetFragile(ctx context.Context, b smartcard.Backend, r *Report, o Options, marker, id string, onResume bool) error {
	pending := *r
	pending.ActiveProbe, pending.Cleanup, pending.CleanupError = marker, "reset_pending", nil
	if err := o.Checkpoint(&pending); err != nil {
		return err
	}
	*r = pending
	if o.Notice != nil {
		o.Notice("factory PIV reset: " + marker)
	}
	if err := resetPIV(ctx, b, r.Device.Reader); err != nil {
		if !errors.Is(err, errResetNotStarted) {
			r.Cleanup, r.CleanupError = "unknown", &Observation{Step: "reset"}
			classifyFailure(r.CleanupError, err)
			if id != "" {
				f := r.Probes[id].Facts
				f["post_trial_reset"] = "failed"
				if f["post_trial_reset_first_failure"] == nil {
					f["post_trial_reset_first_failure"] = r.CleanupError.Failure
					if sw := r.CleanupError.SW; sw != "" {
						f["post_trial_reset_first_sw"] = sw
					}
					var code smartcard.PCSCErr
					if errors.As(err, &code) && pcscNumber(uint64(code.PCSCCode())) {
						f["post_trial_reset_first_pcsc_code"] = code.PCSCCode()
					}
				}
			}
		}
		return errors.Join(err, o.Checkpoint(r))
	}
	if id != "" {
		state := "succeeded"
		if onResume {
			state = "succeeded_on_resume"
		}
		r.Probes[id].Facts["post_trial_reset"] = state
	}
	return nil
}

func finishFragileReset(r *Report, o Options) error {
	clean := *r
	clean.ActiveProbe, clean.Cleanup = "", "factory_reset"
	if err := o.Checkpoint(&clean); err != nil {
		return fmt.Errorf("factory reset completed but final checkpoint failed: %w", err)
	}
	*r = clean
	return nil
}
