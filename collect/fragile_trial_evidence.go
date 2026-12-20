package collect

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Report maps contain Go integers when live and json.Number after LoadReport.
func fragileInteger(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case uint32:
		return int64(x), true
	case json.Number:
		i, err := x.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func fragileNumber(v any, low, high int) (int, bool) {
	n, ok := fragileInteger(v)
	return int(n), ok && n >= int64(low) && n <= int64(high)
}

func fragileCodeFact(v any) (uint32, bool) {
	n, ok := fragileInteger(v)
	return uint32(n), ok && pcscNumber(uint64(n))
}

func fragileCrashCode(code uint32) bool {
	switch code {
	case 0x80100016, 0x80100066: // NOT_TRANSACTED, UNRESPONSIVE_CARD
		return true
	}
	return false
}

func fragileStaleHandleCode(code uint32) bool {
	switch code {
	case 0x80100003, 0x8010000c, 0x80100016, 0x80100017, 0x80100066, 0x80100067, 0x80100068, 0x80100069:
		return true
	}
	return false
}

type fragileRecord struct {
	smartcard.Conn // storage and identity helpers use only Transmit
	remaining      []Observation
}

func (r *fragileRecord) Transmit(cmd []byte) ([]byte, error) {
	if len(r.remaining) == 0 {
		return nil, errors.New("missing trial APDU")
	}
	o := r.remaining[0]
	if o.CommandHex != hex.EncodeToString(cmd) || !recordedFrameValid(o) {
		return nil, errors.New("trial APDU or response differs from expected frame")
	}
	if (cmd[1] == pivtest.InsPutData || o.SW == "6a82" || o.SW == "6d00") && o.ResponseBytes != 0 ||
		cmd[1] == pivtest.InsGetResponse && (o.ResponseBytes == 0 || o.SW != "9000" && o.SW[:2] != "61") {
		return nil, errors.New("malformed trial acknowledgement or continuation")
	}
	r.remaining = r.remaining[1:]
	return hex.DecodeString(o.ResponseHex)
}

// Reexecute the bounded storage helpers against wire bytes, including every
// selector, chained PUT fragment, and GET RESPONSE Le. Check the physical
// step labels too, so that a missing request can't be spliced across phases.
func (r *fragileRecord) frames(fn func(*Session) bool) bool {
	orig := r.remaining
	s := &Session{ctx: context.Background(), Conn: r, result: ProbeResult{Status: "ok", Facts: map[string]any{}}}
	if !fn(s) || s.result.Status != "ok" || len(orig)-len(r.remaining) != len(s.result.Observations) {
		return false
	}
	for i, frame := range s.result.Observations {
		if frame.Step != orig[i].Step {
			return false
		}
	}
	return true
}

func (r *fragileRecord) take(step string) (Observation, bool) {
	if len(r.remaining) == 0 || r.remaining[0].Step != step {
		return Observation{}, false
	}
	o := r.remaining[0]
	r.remaining = r.remaining[1:]
	return o, true
}

func (r *fragileRecord) event(step string) bool {
	if len(r.remaining) == 0 || r.remaining[0] != (Observation{Step: step}) {
		return false
	}
	r.remaining = r.remaining[1:]
	return true
}

func fragilePCSC(o Observation) (uint32, bool) {
	n, err := strconv.ParseUint(o.PCSCCode, 0, 32)
	code := uint32(n)
	return code, err == nil && pcscNumber(n) && o.Failure == "failed_transport" && o.SW == "" &&
		o.ResponseBytes == 0 && o.ResponseHex == "" && o.PCSCCode == fmt.Sprintf("0x%08x", n) && o.PCSCName == pcscNames[code]
}

func (r *fragileRecord) failure(step string, cmd []byte, kind string, codeFact any) (uint32, bool) {
	o, ok := r.take(step)
	if !ok || o.CommandHex != hex.EncodeToString(cmd) {
		return 0, false
	}
	if kind == "simulated_crash" {
		return 0, codeFact == nil && o == (Observation{Step: step, CommandHex: hex.EncodeToString(cmd), Failure: "failed_transport"})
	}
	code, ok := fragilePCSC(o)
	want, named := fragileCodeFact(codeFact)
	return code, ok && named && want == code && kind == "pcsc"
}

// reader_sample_ms is private ordered host evidence, paired one-to-one with
// the reader events. Accept only bounded monotonic intervals; re-derive the
// four public endpoints from the first observed absence and return.
func fragileTimes(v any) ([][2]int, bool) {
	if a, ok := v.([][2]int); ok {
		return a, len(a) >= 1 && len(a) <= fragileMaxSamples
	}
	list, ok := v.([]any)
	if !ok || len(list) < 1 || len(list) > fragileMaxSamples {
		return nil, false
	}
	out := make([][2]int, len(list))
	for i, item := range list {
		pair, ok := item.([]any)
		if !ok || len(pair) != 2 {
			return nil, false
		}
		for j := range pair {
			out[i][j], ok = fragileNumber(pair[j], 0, fragileMaxElapsedMS)
			if !ok {
				return nil, false
			}
		}
	}
	return out, true
}

func (r *fragileRecord) readers(p ProbeResult, times [][2]int, simulated bool) bool {
	if len(times) < 2 || simulated && len(times) != 2 {
		return false
	}
	lastPresent, lastAbsent, end := times[0][0], -1, times[0][1]
	brackets := map[string]int{}
	present := false
	for _, pair := range times[1:] {
		if len(r.remaining) == 0 || pair[0] < end || pair[1] < pair[0] || pair[1] > fragileMaxElapsedMS {
			return false
		}
		// The live loop stops at the first sampled return.
		if _, back := brackets["reappearance_to_ms"]; back {
			return false
		}
		end = pair[1]
		o := r.remaining[0]
		r.remaining = r.remaining[1:]
		if o.CommandHex != "" {
			return false
		}
		code, pcsc := fragilePCSC(o)
		present = false
		switch o.Step {
		case "reader_present":
			if o != (Observation{Step: "reader_present"}) {
				return false
			}
			present = true
			if lastAbsent >= 0 {
				brackets["reappearance_from_ms"], brackets["reappearance_to_ms"] = lastAbsent, end
			}
			lastPresent = pair[0]
		case "reader_absent":
			if o != (Observation{Step: "reader_absent"}) && !(pcsc && code == smartcard.SCardENoReadersAvailable) {
				return false
			}
			if lastAbsent == -1 {
				brackets["disappearance_from_ms"], brackets["disappearance_to_ms"] = lastPresent, end
			}
			lastAbsent = pair[0]
		case "reader_unknown":
			if !pcsc || code == smartcard.SCardENoReadersAvailable {
				return false
			}
		default:
			return false
		}
	}
	for _, k := range fragileBrackets {
		n, expected := brackets[k]
		_, ok := fragileNumber(p.Facts[k], n, n)
		if expected && !ok || !expected && p.Facts[k] != nil {
			return false
		}
	}
	return present && (simulated || len(brackets) == 4)
}

var fragileBrackets = [...]string{"disappearance_from_ms", "disappearance_to_ms", "reappearance_from_ms", "reappearance_to_ms"}

func validateFragileTrial(op string, size int, p ProbeResult) (string, error) {
	unknown := func(step string) (string, error) {
		return "unknown", fmt.Errorf("inconclusive isolated storage trial: %s", step)
	}
	_, sizeOK := fragileNumber(p.Facts["newer_bytes"], size, size)
	replay := fragileReplayMarkers(p)
	if !fragileArgs(op, size) || p.Facts["operation"] != op || !sizeOK || len(p.Observations) > 320 || p.Status != "ok" && p.Status != "crash_recovered" && !replay {
		return unknown("parameters or status")
	}
	// Bound hostile input before handing auth frames to the shared decoder.
	for _, o := range p.Observations {
		if len(o.Step) > 80 || len(o.CommandHex) > 1024 || len(o.ResponseHex) > 2*(storageLimit+6) {
			return unknown("oversized frame")
		}
	}
	r := &fragileRecord{remaining: p.Observations}
	var serial uint32
	if !r.frames(func(s *Session) bool {
		var err error
		serial, err = fragileIdentity(s, "before")
		return err == nil && storageRequireEmpty(s, fragileA) && storageRequireEmpty(s, fragileB)
	}) {
		return unknown("initial identity or storage layout")
	}
	auth := policyRecord{remaining: r.remaining}
	if err := auth.auth("management_auth", pivtest.DefaultMgmtKey); err != nil {
		return unknown("management authentication")
	}
	r.remaining = auth.remaining
	if !r.frames(func(s *Session) bool { return fragileSetup(s, size) }) || !r.event("reader_present") {
		return unknown("ordered fixture writes and exact reads")
	}
	times, ok := fragileTimes(p.Volatile["reader_sample_ms"])
	if !ok || times[0][0] < 0 || times[0][1] < times[0][0] || times[0][1] > fragileMaxElapsedMS {
		return unknown("initial reader sample")
	}
	if replay {
		if outcome := r.replayTimedReadbacks(op, p, size, serial, times); outcome != "" {
			return outcome, nil
		}
		return unknown("timed recovery and pinned readbacks")
	}
	outcome := "clean"
	layoutStep := "after"
	if p.Status == "ok" {
		o, ok := r.take("trigger_part_1")
		if !ok || o.CommandHex != hex.EncodeToString(fragileTriggerCommand(op)) || !recordedFrameValid(o) || o.ResponseHex != "9000" ||
			p.Facts["trigger_sw"] != "9000" || len(times) != 1 || p.Volatile["recovery_io_ms"] != nil {
			return unknown("clean trigger")
		}
		for _, k := range []string{"trigger_kind", "trigger_pcsc_code", "old_version_kind", "old_version_sw", "old_version_pcsc_code", "recovery", "resume_attempted", "resume_a", "resume_b"} {
			if p.Facts[k] != nil {
				return unknown("inconsistent clean facts")
			}
		}
		for _, k := range fragileBrackets {
			if p.Facts[k] != nil {
				return unknown("unobserved reader transition")
			}
		}
	} else {
		if !r.recovery(op, p, serial, times) {
			return unknown("trigger transport, reader samples, old handle or fresh identity")
		}
		outcome = "crash"
		if p.Facts["recovery"] == "on_resume" {
			layoutStep = "resume"
		}
	}
	if !r.frames(func(s *Session) bool {
		a, b := fragileLayout(s, layoutStep, size)
		if p.Facts[layoutStep+"_a"] != a || p.Facts[layoutStep+"_b"] != b || b != "intact" {
			return false
		}
		if outcome == "crash" {
			// Corroborate the transport signature with a lost or altered older
			// object and an intact newer control. In particular, unchanged
			// objects are consistent with unplug before the write. After a
			// delete, absence is also consistent with a completed operation:
			// this measures disruption, not its physical cause.
			return a == "absent" || a == "changed"
		}
		return a == fragileExpectedA(op)
	}) || len(r.remaining) != 0 {
		return unknown("post-operation layout or trailing evidence")
	}
	return outcome, nil
}

func (r *fragileRecord) recovery(op string, p ProbeResult, serial uint32, times [][2]int) bool {
	kind, _ := p.Facts["trigger_kind"].(string)
	sim := kind == "simulated_crash"
	code, ok := r.failure("trigger_part_1", fragileTriggerCommand(op), kind, p.Facts["trigger_pcsc_code"])
	if !ok || p.Facts["trigger_sw"] != nil || p.Facts["old_version_sw"] != nil {
		return false
	}
	if r.event("timed_recovery") {
		return kind == "pcsc" && r.timedRecovery(p, serial, code, times)
	}
	if p.Volatile["recovery_io_ms"] != nil {
		return false
	}
	if sim {
		if !r.event("trigger_simulated_crash") {
			return false
		}
	} else if !fragileCrashCode(code) {
		// A generic timeout, unavailable reader, service failure, etc. is
		// not a crash measurement, even if a fresh handle eventually works.
		return false
	}
	if !r.readers(p, times, sim) || p.Facts["old_version_kind"] != kind {
		return false
	}
	code, ok = r.failure("old_version", []byte(deviceVersionRead), kind, p.Facts["old_version_pcsc_code"])
	if !ok {
		return false
	}
	if sim {
		if !r.event("old_version_simulated_crash") {
			return false
		}
	} else if !fragileStaleHandleCode(code) {
		return false
	}
	close, ok := r.take("close_old")
	if _, pcsc := fragilePCSC(close); !ok || close.CommandHex != "" || close != (Observation{Step: "close_old"}) && !pcsc {
		return false
	}
	for i := 0; i < 21; i++ {
		o, ok := r.take("fresh_connect_failed")
		if !ok {
			break
		}
		if _, ok := fragilePCSC(o); !ok || o.CommandHex != "" {
			return false
		}
	}
	phase := "fresh"
	switch p.Facts["recovery"] {
	case "automatic":
		if p.Facts["resume_attempted"] != nil || p.Facts["resume_a"] != nil || p.Facts["resume_b"] != nil {
			return false
		}
	case "on_resume":
		if p.Facts["resume_attempted"] != true || p.Facts["after_a"] != nil || p.Facts["after_b"] != nil {
			return false
		}
		phase = "resume"
	default:
		return false
	}
	return r.event(phase+"_pinned") && r.frames(func(s *Session) bool {
		id, err := fragileIdentity(s, phase)
		return err == nil && id == serial
	})
}
