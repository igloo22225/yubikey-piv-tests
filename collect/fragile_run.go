package collect

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// checkpointFragile is for the in-flight capture around the trigger. In
// production RunFragile always installs the callback; standalone fixture
// tests can also exercise the probe without a file.
func (s *Session) checkpointFragile() bool {
	if s.saveFragile != nil {
		if err := s.saveFragile(s.result); err != nil {
			s.Fail("could not checkpoint isolated trial")
			return false
		}
	}
	return true
}

// RunFragile is an explicit, isolated storage experiment. A durable private
// checkpoint is required. Resume never repeats a trigger on a dirty layout:
// incomplete captures go to the read-only recovery probe, and completed
// captures are checked and saved before proceeding to factory cleanup. Each
// explicitly selected operation uses its own checkpoint. Callers managing
// multiple files must guard the serial until its pending cleanup is confirmed.
func RunFragile(ctx context.Context, b smartcard.Backend, r *Report, o Options) error {
	if err := authorizeFragile(b, r, o); err != nil {
		return err
	}
	if _, pending := fragileCleanupID(r.ActiveProbe); pending {
		return fmt.Errorf("final factory cleanup is pending; %s", fragileCleanupHint(o))
	}
	active := r.ActiveProbe
	postID, postReset := strings.CutPrefix(active, fragilePostReset)
	if postReset {
		if _, _, ok := FragileTrialID(postID); !ok {
			return errors.New("invalid post-trial reset checkpoint")
		}
		active = postID
	}
	outcomes, err := fragileCampaignOutcomes(r, o, active)
	if err != nil {
		return err
	}
	next, _, err := nextFragileTrial(outcomes, o.FragileOperation)
	if err != nil {
		return err
	}
	switch active {
	case "":
		if r.Cleanup == "" && len(r.Probes) == 0 && r.CleanupError == nil {
			// Pin the selection in the first durable baseline checkpoint, even
			// if the process stops before it has recorded a single trial.
			run := r.Runs[r.RunID]
			run.FragileOperation = o.FragileOperation
			r.Runs[r.RunID] = run
			break // fresh Inspect
		}
		if r.Cleanup != "factory_reset" || len(r.Probes) == 0 {
			return errors.New("not an isolated factory-clean checkpoint")
		}
		if next.op == "" {
			return nil // all evidence present and cleanup already confirmed
		}
	case fragileBaseline:
		if r.Cleanup != "reset_pending" && r.Cleanup != "unknown" {
			return errors.New("inconsistent fragile reset checkpoint")
		}
	default:
		if next.op == "" || active != next.id() || !(r.Cleanup == "reset_pending" && r.CleanupError == nil || postReset && r.Cleanup == "unknown") {
			return errors.New("active trial does not match the pending isolated search")
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var lastID, outcome string
	var partial ProbeResult
	if active != "" && active != fragileBaseline {
		lastID = next.id()
		p := r.Probes[next.id()]
		outcome, err = checkFragileTrial(r, next, p)
		if err != nil {
			if postReset {
				return fmt.Errorf("invalid trial attached to pending post-trial reset: %w", err)
			}
			// May have died before the trigger, inside it, or during reopen.
			// Only the fixture's recovery reader may add evidence here. It
			// cannot manufacture a trigger response from a later object read.
			if fragileSurvivorsRead(r.Device.Serial, next, p) {
				return fmt.Errorf("%s: trial inconclusive after complete pre-reset readback; %s: %w", next.id(), fragileCleanupHint(o), err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			partial, err = prepareFragileReadRetry(r, o, next)
			if err != nil {
				return err
			}
		}
	}
	b, err = inspectFragile(b, r)
	if err != nil {
		if prior, ok := r.Probes[lastID]; ok && outcome == "" {
			// A missing/replaced card can fail the read-only recheck before
			// the object reader opens its own handle. Keep this attempt apart
			// from the trigger and any eventual successful readback.
			obs := Observation{Step: "resume_identity_check"}
			classifyFailure(&obs, err)
			r.Probes[lastID] = archiveFragileRead(prior, ProbeResult{Status: "error", Observations: []Observation{obs}})
			return errors.Join(err, o.Checkpoint(r))
		}
		return err
	}
	if lastID != "" {
		if outcome == "" {
			outcome, err = captureFragile(ctx, b, r, o, next, fragileResumeTrial(next.op, next.size, partial))
			if err != nil {
				return err
			}
		}
		outcomes[next] = outcome
	}
	onResume := lastID != ""
	for {
		// A validated result (including recovery) is already in the report.
		// Persist it with the reset intent *before* any destructive command.
		if err := ctx.Err(); err != nil {
			return err
		}
		marker := fragileBaseline
		if lastID != "" {
			marker = fragilePostReset + lastID
		}
		if err := resetFragile(ctx, b, r, o, marker, lastID, onResume); err != nil {
			return err
		}
		onResume = false
		next, _, err = nextFragileTrial(outcomes, o.FragileOperation)
		if err != nil {
			return err
		}
		if next.op == "" {
			return errors.Join(ctx.Err(), finishFragileReset(r, o))
		}
		if err := ctx.Err(); err != nil {
			return err // baseline marker is safe to retry, including at startup
		}
		r.ActiveProbe = next.id()
		if err := o.Checkpoint(r); err != nil {
			return err
		}
		outcome, err := captureFragile(ctx, b, r, o, next, fragileTrialProbe(next.op, next.size))
		if err != nil {
			return err
		}
		outcomes[next] = outcome
		lastID = next.id()
	}
}

func captureFragile(ctx context.Context, b smartcard.Backend, r *Report, o Options, t fragileTrial, p Probe) (string, error) {
	id := t.id()
	var saveErr error
	var entered bool
	run := p.Run
	p.Run = func(s *Session) {
		entered = true
		s.saveFragile = func(result ProbeResult) error {
			r.Probes[id] = result
			saveErr = o.Checkpoint(r)
			return saveErr
		}
		run(s)
	}
	if o.Notice != nil {
		o.Notice(id)
	}
	if err := ctx.Err(); err != nil {
		if p.Mutates {
			// The pending checkpoint was published, but this process still
			// knows no trial command was sent. Retrying this baseline is safe.
			r.ActiveProbe = fragileBaseline
			return "", errors.Join(err, o.Checkpoint(r))
		}
		return "", err
	}
	result, handleErr := exerciseWithDisposition(ctx, b, r.Device.Reader, p, o, smartcard.LeaveCard)
	// If a recovery connection itself fails, exercise never enters p.Run.
	// Do not replace the original trigger with a lone "connect" observation.
	if prior, ok := r.Probes[id]; ok && !entered {
		result = archiveFragileRead(prior, result)
	}
	r.Probes[id] = result
	saveErr = errors.Join(saveErr, o.Checkpoint(r))
	if n := len(result.Observations); saveErr == nil && n > 0 && result.Observations[n-1] == (Observation{Step: "fresh_window_ended"}) {
		// The saved trial ends at the automatic recovery deadline: the key
		// never passed a fresh identity check on its own.
		return "", errors.Join(fmt.Errorf("%s: the key did not return within the automatic recovery window; checkpoint saved, no factory cleanup attempted. Unplug and replug the key, then run %s for pinned pre-reset object reads", id, fragileResumeCommand(o)), handleErr)
	}
	if err := errors.Join(saveErr, handleErr, ctx.Err()); err != nil {
		return "", fmt.Errorf("%s: no factory cleanup attempted; run %s on the same card and reader: %w", id, fragileResumeCommand(o), err)
	}
	outcome, err := checkFragileTrial(r, t, result)
	if err != nil {
		if fragileSurvivorsRead(r.Device.Serial, t, result) {
			return "", fmt.Errorf("%s: pre-reset readback saved; trial inconclusive; %s: %w", id, fragileCleanupHint(o), err)
		}
		return "", fmt.Errorf("%s: incomplete evidence; run %s on the same card and reader for pinned pre-reset object reads: %w", id, fragileResumeCommand(o), err)
	}
	return outcome, nil
}

func checkFragileTrial(r *Report, t fragileTrial, p ProbeResult) (string, error) {
	outcome, err := validateFragileTrial(t.op, t.size, p)
	if err != nil {
		return "", err
	}
	if outcome != "clean" && outcome != "crash" && outcome != fragileResponseLost {
		return "", errors.New("unrecognized fragile trial outcome")
	}
	if r.Source == "hardware" && (p.Facts["trigger_kind"] == "simulated_crash" || p.Facts["old_version_kind"] == "simulated_crash" || outcome != "clean" && p.Facts["trigger_kind"] != "pcsc") {
		return "", errors.New("simulated crash is not physical PC/SC evidence")
	}
	if p.Facts["old_version_sw"] == "9000" {
		// A successful GET VERSION is evidence that the original handle
		// answered. Bind its raw payload to the report firmware's wire version
		// as well as verifying the exact before/after serials via replay.
		matched := false
		for _, o := range p.Observations {
			if o.Step != "old_version" {
				continue
			}
			v, err := hex.DecodeString(o.ResponseHex)
			matched = err == nil && len(v) == 5 && v[3] == 0x90 && v[4] == 0 && fragileVersionMatches(v[:3], r.Device.Firmware)
			break
		}
		if !matched {
			return "", errors.New("old-handle GET VERSION does not match the report firmware")
		}
	}
	// Bind the same wire identity (including continuations or the legacy OTP
	// path) to the enclosing device, not just to the fresh handle in the trial.
	record := fragileRecord{remaining: p.Observations}
	if !record.frames(func(s *Session) bool {
		serial, err := fragileIdentity(s, "before")
		return err == nil && serial == r.Device.Serial
	}) {
		return "", errors.New("trial serial readback does not match report serial")
	}
	return outcome, nil
}
