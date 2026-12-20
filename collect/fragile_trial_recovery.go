package collect

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const (
	fragileAutoSamples   = 61                     // replay bound of the original untimed reader-cycle protocol
	fragileMaxSamples    = 1 + fragileAutoSamples // includes pre-trigger sample
	fragileMaxElapsedMS  = 90000                  // includes trigger I/O and checkpoint latency
	fragileFreshWindow   = 85 * time.Second
	fragileFreshAttempts = 24 // at 0, 1, 3, 7, 11, ... seconds
)

func fragileTriggerCommand(op string) []byte {
	body := append(storageSelector(fragileA), pivtest.EncodeTLV(0x53, fragileReplacement(op))...)
	return idShortCommand(0, pivtest.InsPutData, 0x3f, 0xff, body)
}

// No caller-selected command, no unpoison, no chaining or retry. A regular
// Session.Exchange here would only replay s.broken (or the guard's refusal).
func (c *deviceConn) fragileOldVersion() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.raw == nil || !c.fragileVersionPending || c.refused == nil || !c.verified || c.app != devicePIV {
		return nil, fmt.Errorf("%w: no pending old-handle sample", ErrGuardRejected)
	}
	c.fragileVersionPending = false
	return c.raw.Transmit([]byte(deviceVersionRead))
}

func fragileSampleOld(s *Session) {
	o := Observation{Step: "old_version", CommandHex: hex.EncodeToString([]byte(deviceVersionRead))}
	raw, err := s.Conn.(*deviceConn).fragileOldVersion()
	o.ResponseHex = hex.EncodeToString(raw)
	if err == nil && len(raw) < 2 {
		err = errors.New("truncated old-handle version response")
	}
	if err != nil {
		classifyFailure(&o, err)
		storageRecordError(s, "old_version", err)
		kind := fragileTransport(s, err)
		if kind == "" {
			kind = fragileOtherFailure(err)
		}
		s.Fact("old_version_kind", kind)
	} else {
		o.ResponseBytes = len(raw) - 2
		o.SW = fmt.Sprintf("%04x", binary.BigEndian.Uint16(raw[o.ResponseBytes:]))
		s.Fact("old_version_sw", o.SW)
	}
	s.result.Observations = append(s.result.Observations, o)
	if s.result.Facts["old_version_kind"] == "simulated_crash" {
		fragileEvent(s, "old_version_simulated_crash", nil)
	}
}

func fragileWait(s *Session, interval time.Duration) bool {
	t := time.NewTimer(interval)
	defer t.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func fragileRecover(s *Session, p *fragilePoll, serial uint32, size int, kind string) bool {
	s.Fact("recovery", "incomplete")
	p.sample(s) // original reader enumeration is independent of old-handle I/O
	if s.ctx.Err() != nil {
		return false
	}
	start := p.elapsed()
	fragileSampleOld(s)
	timed := kind == "pcsc"
	if timed {
		p.record(s, start, p.elapsed())
	}
	if !s.checkpointFragile() {
		return false
	}
	start = p.elapsed()
	err := s.Conn.Close(smartcard.LeaveCard)
	s.Conn = nil
	if timed {
		p.record(s, start, p.elapsed())
	}
	fragileEvent(s, "close_old", err)
	if !s.checkpointFragile() {
		return false
	}
	g := s.Backend.(*deviceBackend)
	original := g.activeReaderName()
	deadline := p.start.Add(fragileFreshWindow)
	for i := 0; i < fragileFreshAttempts && s.ctx.Err() == nil && time.Now().Before(deadline); i++ {
		if timed {
			p.sample(s) // still samples the original binding, even when absent
		}
		if s.ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		start = p.elapsed()
		c, err := g.fragileReconnect()
		end := p.elapsed()
		if timed {
			p.record(s, start, end)
		}
		if err == nil {
			s.Conn, s.broken = c, nil
			if !fragilePinned(s) {
				return false
			}
			fragileEvent(s, "fresh_pinned", nil)
			if timed {
				binding := "same"
				if original != g.activeReaderName() {
					binding = "different"
				}
				fragileEvent(s, "fresh_reader_"+binding, nil)
			}
			id, err := fragileIdentity(s, "fresh")
			if err != nil || id != serial || !s.checkpointFragile() {
				return false
			}
			a, b := fragileLayout(s, "after", size)
			if a == "unknown" || b == "unknown" {
				return false
			}
			if timed {
				s.Fact("recovery", "during_polling")
			} else {
				s.Fact("recovery", "automatic")
			}
			return true
		}
		fragileEvent(s, "fresh_connect_failed", err)
		if !s.checkpointFragile() || !timed {
			return false
		}
		code, ok := fragilePCSC(s.result.Observations[len(s.result.Observations)-1])
		if !ok || !fragileRetryCode(code) || !fragileWait(s, min(fragileRetryDelay(i), time.Until(deadline))) {
			return false
		}
	}
	if s.ctx.Err() != nil {
		s.result.Status, s.result.Detail = "interrupted", "reader recovery interrupted"
	} else if !time.Now().Before(deadline) {
		fragileEvent(s, "fresh_window_ended", nil)
	}
	return false
}

func fragileRetryDelay(i int) time.Duration { return time.Second << min(i, 2) }

func fragileRetryCode(code uint32) bool {
	switch code {
	case 0x80100009, 0x8010000a, 0x8010000c, 0x80100016, 0x80100017, 0x8010002e, 0x80100066, 0x80100067, 0x80100068, 0x80100069:
		return true
	}
	return false
}

// Supplement a partial checkpoint on a newly admitted pinned handle. The
// process may have restarted or the operator may have replugged the device.
// Neither the cause nor the missing old-handle sample is knowable on resume.
// This probe never writes. It can complete a crash observation only if the
// original checkpoint already proves the trigger, sampled recovery, actual
// old-handle result, and close. Otherwise retain the supplementary layout as
// partial evidence and leave the active ID pending.
func fragileResumeTrial(op string, size int, prior ProbeResult) Probe {
	return Probe{ID: fmt.Sprintf("G.fragile_%s.%d", op, size), Group: "isolated", Run: func(s *Session) {
		s.result = prior
		s.result.Facts = maps.Clone(prior.Facts)
		s.result.Observations = slices.Clone(prior.Observations)
		if s.result.Facts == nil {
			s.result.Facts = make(map[string]any)
		}
		if s.result.Status == "" || s.result.Status == "ok" || s.result.Status == "crash_recovered" {
			s.result.Status = "error"
		}
		if !fragileArgs(op, size) || !fragilePinned(s) || s.result.Facts["resume_attempted"] != nil {
			return
		}
		s.result.Facts["resume_attempted"] = true
		s.transcript = true
		fragileEvent(s, "resume_pinned", nil)
		id, err := fragileIdentity(s, "resume")
		if err == nil && id == s.Backend.(*deviceBackend).serial {
			fragileLayout(s, "resume", size)
			candidate := s.result
			candidate.Facts = maps.Clone(s.result.Facts)
			candidate.Status, candidate.Detail = "crash_recovered", ""
			candidate.Facts["recovery"] = "on_resume"
			if _, err := validateFragileTrial(op, size, candidate); err == nil {
				s.result = candidate
			} else {
				s.result.Status, s.result.Detail = "error", "pinned readback on resume; earlier trial evidence incomplete"
			}
		}
	}}
}
