package collect

import (
	"encoding/hex"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Intervals are durations since the start of the pre-trigger listing, never
// timestamps or a claim about what happened between two samples. A successful
// admission includes the backend's exclusive connect and identity checks.
type fragileTimedCall struct {
	Step       string `json:"event"`
	Start      int    `json:"start_ms"`
	End        int    `json:"end_ms"`
	Code       uint32 `json:"pcsc_code,omitzero"`
	VersionHex string `json:"version_hex,omitempty"` // only the fixed three-byte GET VERSION payload
}

const fragileInvalidValue uint32 = 0x80100011 // SCARD_E_INVALID_VALUE
const fragileReboundBasis = "original_reader_disappeared_and_serial_admitted_on_different_reader"

func (r *fragileRecord) timedCalls(p ProbeResult, readers [][2]int, trigger uint32) ([]fragileTimedCall, bool) {
	io, ok := fragileTimes(p.Volatile["recovery_io_ms"])
	if !ok || len(io) > 3+fragileFreshAttempts || len(readers) < 1 {
		return nil, false
	}
	var calls []fragileTimedCall
	add := func(step string, times *[][2]int, code uint32) bool {
		if len(*times) == 0 {
			return false
		}
		t := (*times)[0]
		if t[0] < 0 || t[1] < t[0] || t[1] > fragileMaxElapsedMS || len(calls) > 0 && t[0] < calls[len(calls)-1].End {
			return false
		}
		*times = (*times)[1:]
		calls = append(calls, fragileTimedCall{Step: step, Start: t[0], End: t[1], Code: code})
		return true
	}
	listing := func() bool {
		if len(r.remaining) == 0 {
			return false
		}
		o := r.remaining[0]
		code, pcsc := fragilePCSC(o)
		switch o.Step {
		case "reader_present":
			if o != (Observation{Step: o.Step}) {
				return false
			}
		case "reader_absent":
			if o != (Observation{Step: o.Step}) && !(pcsc && code == smartcard.SCardENoReadersAvailable) {
				return false
			}
		case "reader_unknown":
			if !pcsc || code == smartcard.SCardENoReadersAvailable {
				return false
			}
		default:
			return false
		}
		r.remaining = r.remaining[1:]
		return o.CommandHex == "" && add(o.Step, &readers, code)
	}
	if !add("reader_present", &readers, 0) || !add("trigger", &io, trigger) || !listing() {
		return calls, false
	}
	old, ok := r.take("old_version")
	if !ok || old.CommandHex != hex.EncodeToString([]byte(deviceVersionRead)) {
		return calls, false
	}
	oldCode, staleResult := fragilePCSC(old)
	oldStep := "old_version"
	if !staleResult {
		// Preserve subsequent measured attempts even on a responsive handle.
		// Only the PC/SC failure branch can certify a disruption.
		oldStep = "old_version_other_result"
		if old.SW == "9000" && old.ResponseBytes == 3 && recordedFrameValid(old) {
			oldStep = "old_version_returned_version"
		}
		oldCode = 0
	}
	if !add(oldStep, &io, oldCode) {
		return calls, false
	}
	if oldStep == "old_version_returned_version" {
		calls[len(calls)-1].VersionHex = hexField(old.ResponseHex[:6], 3, 3)
	}
	close, ok := r.take("close_old")
	code, pcsc := fragilePCSC(close)
	if !ok || close.CommandHex != "" || close != (Observation{Step: "close_old"}) && !pcsc || !add("close_old", &io, code) {
		return calls, false
	}
	for len(readers) > 0 {
		if !listing() {
			return calls, false
		}
		// Enumeration can start within the window and finish after it. In
		// that case the collector did not make one more admission attempt.
		if len(io) == 0 && len(readers) == 0 && len(r.remaining) > 0 && r.remaining[0] == (Observation{Step: "fresh_window_ended"}) {
			break
		}
		if r.event("fresh_pinned") {
			binding := "same"
			if !r.event("fresh_reader_same") {
				if !r.event("fresh_reader_different") {
					return calls, false
				}
				binding = "different"
			}
			if !add("fresh_serial_admitted_"+binding+"_reader", &io, 0) {
				return calls, false
			}
			break
		}
		o, ok := r.take("fresh_connect_failed")
		code, typed := fragilePCSC(o)
		if !ok || o.CommandHex != "" {
			return calls, false
		}
		if !typed {
			// A guard rejection, status word, or an untyped native error is
			// still an attempt. Keep the wire observation private and leave
			// the disposition inconclusive; don't assign a PC/SC error code.
			add("fresh_identity_attempt_other_failure", &io, 0)
			return calls, false
		}
		if !add("fresh_identity_attempt_failed", &io, code) {
			return calls, false
		}
	}
	return calls, len(io) == 0 && len(readers) == 0
}

func (r *fragileRecord) timedRecovery(p ProbeResult, serial, trigger uint32, readers [][2]int) bool {
	calls, ok := r.timedCalls(p, readers, trigger)
	if !ok || fragileTimedBasis(p.Facts, calls) == "" {
		return false
	}
	phase := "fresh"
	if p.Facts["recovery"] == "on_resume" {
		if !r.event("fresh_window_ended") || !r.event("resume_pinned") {
			return false
		}
		phase = "resume"
	}
	return r.frames(func(s *Session) bool {
		id, err := fragileIdentity(s, phase)
		return err == nil && id == serial
	})
}

// Shared by wire replay and by presentation consistency checks on an already
// redacted summary. Only the former has authenticated fixture and serial data.
func fragileTimedBasis(f map[string]any, calls []fragileTimedCall) string {
	// Ordinary during-polling trials end at the initial survivor reads. The
	// historical replay path separately verifies its supplementary readback.
	if f["recovery"] == "during_polling" && (f["resume_attempted"] != nil || f["resume_a"] != nil || f["resume_b"] != nil) {
		return ""
	}
	basis := classifyFragileCalls(f, calls)
	if basis == fragileResponseLost {
		return ""
	}
	return basis
}

// Validate the whole measurement before assigning either verdict: at most
// 24 admissions starting before 85 s, all intervals ending by 90 s, with
// at least 1, 2, then 4 s between a failed call and the next listing. The
// same grammar and bounds apply regardless of the mixture of retry codes.
func classifyFragileCalls(f map[string]any, calls []fragileTimedCall) string {
	if len(calls) < 7 || len(calls) > 5+2*fragileFreshAttempts {
		return ""
	}
	terminalListing := len(calls)%2 == 0
	deadlineMS := int(fragileFreshWindow.Milliseconds())
	if terminalListing {
		c := calls[len(calls)-1]
		if f["recovery"] != "on_resume" || c.Start >= deadlineMS || c.End < deadlineMS {
			return ""
		}
	}
	trigger, ok := fragileCodeFact(f["trigger_pcsc_code"])
	if f["trigger_kind"] != "pcsc" || !ok || (!fragileCrashCode(trigger) && trigger != smartcard.SCardEReaderUnavailable) || f["trigger_sw"] != nil {
		return ""
	}
	old, oldOK := fragileCodeFact(f["old_version_pcsc_code"])
	version := calls[3]
	responsive := version.Step == "old_version_returned_version"
	if responsive {
		if version.Code != 0 || hexField(version.VersionHex, 3, 3) == "" || f["old_version_sw"] != "9000" ||
			f["old_version_kind"] != nil || f["old_version_pcsc_code"] != nil || f["old_version_pcsc_name"] != nil {
			return ""
		}
	} else if version.Step != "old_version" || version.Code != old || !oldOK || f["old_version_kind"] != "pcsc" || f["old_version_sw"] != nil {
		return ""
	}
	for i, c := range calls {
		if c.Start < 0 || c.End < c.Start || c.End > fragileMaxElapsedMS || i > 0 && c.Start < calls[i-1].End {
			return ""
		}
	}
	close := calls[4]
	if calls[0].Step != "reader_present" || calls[0].Code != 0 || calls[1].Step != "trigger" || calls[1].Code != trigger || close.Step != "close_old" {
		return ""
	}
	if close.Code != 0 && (responsive || !fragileStaleHandleCode(close.Code)) {
		return ""
	}
	brackets := map[string]int{}
	lastPresent, lastAbsent := calls[0].Start, -1
	allListed, allCardFailures := true, true
	failed := 0
	for i := 2; i < len(calls); i++ {
		c := calls[i]
		if i == 3 || i == 4 {
			continue
		}
		if i >= 6 && i%2 == 0 {
			if c.Start >= int(fragileFreshWindow.Milliseconds()) {
				return ""
			}
			if failed > 0 && calls[i-1].Start-calls[i-2].End < int(fragileRetryDelay(failed-1).Milliseconds()) {
				return ""
			}
			switch c.Step {
			case "fresh_identity_attempt_failed":
				if !fragileRetryCode(c.Code) {
					return ""
				}
				allCardFailures = allCardFailures && fragileCrashCode(c.Code)
				failed++
			case "fresh_serial_admitted_same_reader", "fresh_serial_admitted_different_reader":
				if i != len(calls)-1 || c.Code != 0 {
					return ""
				}
			default:
				return ""
			}
			continue
		}
		switch c.Step {
		case "reader_present":
			if c.Code != 0 {
				return ""
			}
			if _, back := brackets["reappearance_to_ms"]; lastAbsent >= 0 && !back {
				brackets["reappearance_from_ms"], brackets["reappearance_to_ms"] = lastAbsent, c.End
			}
			lastPresent = c.Start
		case "reader_absent":
			if c.Code != 0 && c.Code != smartcard.SCardENoReadersAvailable {
				return ""
			}
			if lastAbsent < 0 {
				brackets["disappearance_from_ms"], brackets["disappearance_to_ms"] = lastPresent, c.End
			}
			lastAbsent = c.Start
			allListed = false
		case "reader_unknown":
			if !pcscNumber(uint64(c.Code)) || c.Code == smartcard.SCardENoReadersAvailable {
				return ""
			}
			allListed = false
		default:
			return ""
		}
	}
	for _, k := range fragileBrackets {
		n, want := brackets[k]
		if _, ok := fragileNumber(f[k], n, n); want && !ok || !want && f[k] != nil {
			return ""
		}
	}
	last := calls[len(calls)-1]
	if terminalListing {
		if failed == 0 || last.Start-calls[len(calls)-2].End < int(fragileRetryDelay(failed-1).Milliseconds()) {
			return ""
		}
		last = calls[len(calls)-2]
	}
	switch f["recovery"] {
	case "during_polling":
		if last.Step == "fresh_identity_attempt_failed" {
			return ""
		}
	case "on_resume":
		if last.Step != "fresh_identity_attempt_failed" || !terminalListing && last.End < int((fragileFreshWindow-fragileRetryDelay(failed-1)).Milliseconds()) || f["resume_attempted"] != true || f["after_a"] != nil || f["after_b"] != nil {
			return ""
		}
	default:
		return ""
	}
	if responsive {
		// The trigger reply was lost, but this handle answered. Only close
		// the measured first-admission path with an exactly known layout.
		a := f["after_a"]
		knownA := a == "absent" || f["operation"] == "overwrite" && (a == "replacement" || a == "original")
		if trigger == 0x80100016 && allListed && failed == 0 && last.Step == "fresh_serial_admitted_same_reader" && knownA && f["after_b"] == "intact" {
			return fragileResponseLost
		}
		return ""
	}
	if !fragileStaleHandleCode(old) {
		// INVALID_VALUE describes the fixed GET VERSION call. Only the
		// independent listing and verified re-admission establish disruption.
		if old == fragileInvalidValue && lastAbsent >= 0 && last.Step == "fresh_serial_admitted_different_reader" {
			return fragileReboundBasis
		}
		return ""
	}
	switch {
	case lastAbsent >= 0:
		return "original_reader_disappeared_and_layout_verified"
	case last.Step == "fresh_serial_admitted_different_reader":
		// The fresh backend admission can observe a new, verified instance
		// after the last timed enumeration. There is no disappearance bracket.
		return "verified_reader_binding_changed_without_sampled_disappearance"
	case trigger == smartcard.SCardEReaderUnavailable:
		// A reader-unavailable trigger itself still requires independent
		// evidence of disappearance or a verified new binding, above.
		return ""
	case allListed && failed == 0 && !(f["operation"] == "delete" && f["after_a"] == "absent"):
		return "old_handle_failed_first_fresh_identity_succeeded"
	case allListed && failed == 1 && allCardFailures && f["recovery"] == "during_polling":
		return "reader_listed_one_failed_fresh_identity_attempt"
	case allListed && failed >= 2 && allCardFailures:
		return "reader_listed_repeated_fresh_identity_failures"
	case f["operation"] == "delete" && f["recovery"] == "during_polling" && f["after_a"] == "absent" && f["after_b"] == "intact":
		// A lost reply and the expected deleted layout are sufficient for
		// this measurement. Neither a retry nor a listing error proves a
		// reader disappeared or the card itself became unresponsive.
		return fragileResponseLost
	}
	return ""
}
