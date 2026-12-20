package collect

import "github.com/igloo22225/yubikey-piv-tests/smartcard"

// The operation was not acknowledged on this connection. A fresh handle
// verified the reported layout; this does not establish an outage.
const fragileResponseLost = "response_lost"

func fragileReplayMarkers(p ProbeResult) bool {
	if p.Status != "error" && p.Status != fragileResponseLost {
		return false
	}
	reset := p.Facts["post_trial_reset"]
	switch reset {
	case nil, "succeeded", "failed", "succeeded_on_resume":
	default:
		return false
	}
	failure := p.Facts["post_trial_reset_first_failure"]
	sw, code := p.Facts["post_trial_reset_first_sw"], p.Facts["post_trial_reset_first_pcsc_code"]
	if failure != nil {
		if reset != "failed" && reset != "succeeded_on_resume" {
			return false
		}
		label, _ := failure.(string)
		_, validCode := fragileCodeFact(code)
		if publicEnum(label, "guard_rejected", "failed_transport", "error", "unmodeled", "interrupted") == "" ||
			sw != nil && hexField(sw, 2, 2) == "" || code != nil && !validCode {
			return false
		}
	} else if reset == "failed" || sw != nil || code != nil {
		return false
	}
	if p.Status == fragileResponseLost {
		return p.Detail == ""
	}
	// Only actual refusal states of earlier builds are eligible for replay.
	if p.Facts["resume_attempted"] == nil {
		return p.Detail == "inconclusive isolated storage trial: trigger transport, reader samples, old handle or fresh identity" && reset == nil
	}
	return p.Facts["resume_attempted"] == true && p.Detail == "pinned readback on resume; earlier trial evidence incomplete" &&
		(reset == nil || reset == "succeeded_on_resume" || reset == "failed")
}

// The old collector rejected this complete timed incident before taking a
// second set of pinned reads on resume. Require that exact measurement and
// successful explicit cleanup, independently of the historical error label.
func fragileHistoricalRebound(f map[string]any, calls []fragileTimedCall, basis string) bool {
	return basis == fragileReboundBasis && len(calls) == 7 && calls[1].Code == smartcard.SCardEReaderUnavailable &&
		calls[2].Step == "reader_absent" && calls[5].Step == "reader_absent" &&
		f["resume_attempted"] == true && f["after_a"] == "absent" && f["after_b"] == "intact" &&
		f["resume_a"] == "absent" && f["resume_b"] == "intact" && f["post_trial_reset"] == "succeeded_on_resume"
}

func fragileLostReplyReadbacks(f map[string]any) bool {
	if f["resume_attempted"] == nil {
		return f["resume_a"] == nil && f["resume_b"] == nil
	}
	a, ok := f["after_a"].(string)
	return ok && f["resume_attempted"] == true && f["resume_a"] == a && f["resume_b"] == "intact"
}

// The common replay has already verified the initial serial, baseline,
// authentication, fixture writes/readbacks, and initial reader listing.
func (r *fragileRecord) replayTimedReadbacks(op string, p ProbeResult, size int, serial uint32, times [][2]int) string {
	for _, step := range []string{"trigger", "old_version"} {
		if step == "old_version" && p.Facts["old_version_sw"] == "9000" {
			continue // the timed parser checks the exact response and absence of an error
		}
		code, ok := fragileCodeFact(p.Facts[step+"_pcsc_code"])
		// storageRecordError omitted the name fact for unmapped codes,
		// including INVALID_VALUE in the historical report.
		var name any
		if value, known := pcscNames[code]; known {
			name = value
		}
		if !ok || p.Facts[step+"_pcsc_name"] != name {
			return ""
		}
	}
	code, ok := r.failure("trigger_part_1", fragileTriggerCommand(op), "pcsc", p.Facts["trigger_pcsc_code"])
	if !ok || !r.event("timed_recovery") {
		return ""
	}
	calls, ok := r.timedCalls(p, times, code)
	if !ok {
		return ""
	}
	basis := classifyFragileCalls(p.Facts, calls)
	var outcome string
	switch {
	case basis == fragileResponseLost && fragileLostReplyReadbacks(p.Facts):
		outcome = fragileResponseLost
	case p.Status == "error" && fragileHistoricalRebound(p.Facts, calls, basis):
		outcome = "crash"
	default:
		return ""
	}
	read := func(identity, layout string) bool {
		return r.frames(func(s *Session) bool {
			id, err := fragileIdentity(s, identity)
			if err != nil || id != serial {
				return false
			}
			a, b := fragileLayout(s, layout, size)
			return a == p.Facts[layout+"_a"] && b == "intact" && b == p.Facts[layout+"_b"]
		})
	}
	if !read("fresh", "after") {
		return ""
	}
	if p.Facts["resume_attempted"] == true && (!r.event("resume_pinned") || !read("resume", "resume")) {
		return ""
	}
	if len(r.remaining) != 0 {
		return ""
	}
	return outcome
}
