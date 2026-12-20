package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// One layout, two independent operations. The isolated coordinator owns the
// fresh factory baseline, checkpointing, and decision whether it is safe to
// clean up. This probe never resets PIV or rewrites a survivor.
const fragileA, fragileB = storageScratch, storageFirstRetired

func fragileArgs(op string, size int) bool {
	return (op == "overwrite" || op == "delete") && size >= 1 && size <= 3000
}

func fragileReplacement(op string) []byte {
	if op == "delete" {
		return nil
	}
	return storageValue(fragileA, 200)
}

func fragileTrialProbe(op string, size int) Probe {
	return Probe{ID: fmt.Sprintf("G.fragile_%s.%d", op, size), Group: "isolated", Mutates: true, Run: func(s *Session) {
		if !fragileArgs(op, size) || !fragilePinned(s) {
			s.Fail("invalid isolated fixture or unverified connection")
			return
		}
		s.transcript = true // raw evidence is required even for a clean trial
		s.Fact("operation", op)
		s.Fact("newer_bytes", size)
		serial, err := fragileIdentity(s, "before")
		if err != nil || serial != s.Backend.(*deviceBackend).serial {
			s.Fail("initial card identity check failed")
			return
		}
		if !storageRequireEmpty(s, fragileA) || !storageRequireEmpty(s, fragileB) {
			return
		}
		if err := (lifeCard{s}).at("management_auth").AuthMgmt(pivtest.DefaultMgmtKey); storageFailed(s, "management_auth", err) {
			return
		}
		if !fragileSetup(s, size) {
			return
		}
		if !s.checkpointFragile() {
			return
		}
		clock := fragilePoll{start: time.Now()}
		if clock.sample(s) != "present" {
			s.Fail("pinned reader not present before trigger")
			return
		}
		triggerStart := clock.elapsed()
		sw, err := storagePut(s, "trigger", fragileA, fragileReplacement(op))
		triggerEnd := clock.elapsed()
		if err == nil {
			s.Fact("trigger_sw", fmt.Sprintf("%04x", sw))
			if !s.checkpointFragile() {
				return
			}
			if !storageRequireSW(s, "trigger", sw, nil, pivtest.SWOK) {
				return
			}
			a, b := fragileLayout(s, "after", size)
			if a != fragileExpectedA(op) || b != "intact" {
				s.Fail("clean trigger did not leave the expected fixture contents")
				return
			}
		} else {
			storageRecordError(s, "trigger", err)
			kind := fragileTransport(s, err)
			if kind == "" {
				s.Fact("trigger_kind", fragileOtherFailure(err))
				return
			}
			s.Fact("trigger_kind", kind)
			if kind == "simulated_crash" {
				fragileEvent(s, "trigger_simulated_crash", nil)
			} else {
				fragileEvent(s, "timed_recovery", nil)
				clock.record(s, triggerStart, triggerEnd)
			}
			if !s.checkpointFragile() {
				return
			}
			if !fragileRecover(s, &clock, serial, size, kind) {
				return
			}
			s.result.Status, s.result.Detail = "crash_recovered", ""
			if kind == "pcsc" {
				candidate := s.result
				candidate.Status = fragileResponseLost
				if _, err := validateFragileTrial(op, size, candidate); err == nil {
					s.result = candidate
					return
				}
			}
		}
		// Run the same checker used on persisted trials before offering any
		// conclusion to the coordinator. Keep incomplete recovery evidence.
		if _, err := validateFragileTrial(op, size, s.result); err != nil {
			s.result.Status, s.result.Detail = "error", err.Error()
		}
	}}
}

func fragilePinned(s *Session) bool {
	g, ok := s.Backend.(*deviceBackend)
	c, guarded := s.Conn.(*deviceConn)
	return ok && guarded && g.valid() && s.Reader == g.reader && c.verified && c.serial == g.serial
}

// Repeat the actual serial read on the admitted handle so the private
// transcript binds post-recovery reads to the initial card even offline.
func fragileIdentity(s *Session, step string) (uint32, error) {
	c := lifeCard{s}
	b, err := c.cmd(step+".serial", 0xf8, 0, 0, nil)
	if errors.Is(err, pivtest.SWError(pivtest.SWInsNotSupported)) {
		if _, err := c.cmd(step+".select_otp", 0xa4, 4, 0, []byte(deviceOTPLegacy)); err != nil {
			return 0, err
		}
		b, err = c.cmd(step+".otp_serial", 1, 0x10, 0, nil)
		if err == nil {
			b = bytes.Clone(b)
			_, err = c.cmd(step+".restore_piv", 0xa4, 4, 0, []byte(devicePIV))
		}
	}
	if err != nil || len(b) != 4 || binary.BigEndian.Uint32(b) == 0 {
		return 0, errors.New("missing card identity")
	}
	return binary.BigEndian.Uint32(b), nil
}

func fragileSetup(s *Session, size int) bool {
	a, b := storageValue(fragileA, 134), storageValue(fragileB, size)
	sw, err := storagePut(s, "create_a", fragileA, a)
	if !storageRequireSW(s, "create_a", sw, err, pivtest.SWOK) {
		return false
	}
	sw, err = storagePut(s, "create_b", fragileB, b)
	return storageRequireSW(s, "create_b", sw, err, pivtest.SWOK) &&
		storageReadback(s, "before_a", fragileA, a) && storageReadback(s, "before_b", fragileB, b)
}

func fragileExpectedA(op string) string {
	if op == "delete" {
		return "absent"
	}
	return "replacement"
}

func fragileLayout(s *Session, step string, size int) (string, string) {
	read := func(label string, id uint32) string {
		b, sw, err := storageGet(s, step+"_"+label, id)
		switch {
		case err != nil:
			return "unknown"
		case sw == pivtest.SWFileNotFound:
			return "absent"
		case sw != pivtest.SWOK:
			return "unknown"
		case id == fragileB && bytes.Equal(b, storageValue(id, size)):
			return "intact"
		case id == fragileA && bytes.Equal(b, storageValue(id, 134)):
			return "original"
		case id == fragileA && bytes.Equal(b, fragileReplacement("overwrite")):
			return "replacement"
		default:
			return "changed"
		}
	}
	a := read("a", fragileA)
	s.Fact(step+"_a", a)
	b := read("b", fragileB)
	s.Fact(step+"_b", b)
	return a, b
}

func fragileTransport(s *Session, err error) string {
	if errors.Is(err, ErrGuardRejected) || errors.Is(err, fakeyk.ErrNotModeled) || s.ctx.Err() != nil {
		return ""
	}
	var sw pivtest.SWError
	if errors.As(err, &sw) {
		return ""
	}
	var code smartcard.PCSCErr
	if errors.As(err, &code) && pcscNumber(uint64(code.PCSCCode())) {
		return "pcsc"
	}
	if c, ok := s.Conn.(*deviceConn); ok && c.simulated && !s.Backend.(*deviceBackend).physical && errors.Is(err, fakeyk.ErrCrashed) {
		return "simulated_crash"
	}
	return ""
}

func fragileOtherFailure(err error) string {
	switch {
	case errors.Is(err, ErrGuardRejected):
		return "guard_rejected"
	case errors.Is(err, fakeyk.ErrNotModeled):
		return "unmodeled"
	default:
		return "other_failure"
	}
}

// The four bracket endpoints are relative to the start of the pre-trigger
// reader sample. They bound sampled transitions, not device reboot time.
type fragilePoll struct {
	start                   time.Time
	lastPresent, lastAbsent int
	seenPresent, lost, back bool
}

func (p *fragilePoll) elapsed() int { return int(time.Since(p.start).Milliseconds()) }

// In wire order: trigger, fixed old-handle read, LeaveCard close, then one
// interval for each fresh reconnect/identity attempt. All share the reader
// sample clock; no process-relative time is carried across a resume.
func (p *fragilePoll) record(s *Session, start, end int) {
	pairs, _ := s.result.Volatile["recovery_io_ms"].([][2]int)
	s.result.Volatile["recovery_io_ms"] = append(pairs, [2]int{start, end})
}

func fragileEvent(s *Session, step string, err error) {
	o := Observation{Step: step}
	if err != nil {
		classifyFailure(&o, err)
	}
	s.result.Observations = append(s.result.Observations, o)
}

func (p *fragilePoll) sample(s *Session) string {
	start := p.elapsed()
	readers, err := s.Backend.Readers()
	end := p.elapsed()
	state := "present"
	var code smartcard.PCSCErr
	switch {
	case err != nil && !(errors.As(err, &code) && code.PCSCCode() == smartcard.SCardENoReadersAvailable):
		state = "unknown"
	case !slices.Contains(readers, s.Reader) || err != nil:
		state = "absent"
		if p.seenPresent && !p.lost {
			p.lost = true
			s.Fact("disappearance_from_ms", p.lastPresent)
			s.Fact("disappearance_to_ms", end)
		}
		p.lastAbsent = start
	default:
		p.seenPresent = true
		if p.lost && !p.back {
			p.back = true
			s.Fact("reappearance_from_ms", p.lastAbsent)
			s.Fact("reappearance_to_ms", end)
		}
		p.lastPresent = start
	}
	fragileEvent(s, "reader_"+state, err)
	if s.result.Volatile == nil {
		s.result.Volatile = make(map[string]any)
	}
	samples, _ := s.result.Volatile["reader_sample_ms"].([][2]int)
	s.result.Volatile["reader_sample_ms"] = append(samples, [2]int{start, end})
	return state
}
