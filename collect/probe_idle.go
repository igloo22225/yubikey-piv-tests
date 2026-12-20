package collect

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func idleProbes() []Probe {
	return []Probe{{ID: "H.idle_lifecycle", Group: "H", Slow: true, Mutates: true, Run: idleLifecycle}}
}

// The ordinary PC/SC backend establishes a context per connection and releases
// it on close. These observations include that implementation, the resource
// manager, reader, and device. They neither measure electrical power nor tell
// us if another process opened the reader during a disconnected interval.
const idleScope = "PIN status on this transport, reader and card (see run OS, backend and stack); PC/SC uses a fresh context on reopen. No electrical power or other-client activity measurement."

// Reopening cannot be passive: the guard selects PIV to establish the applet
// and read the serial. Legacy serial lookup also switches to OTP and back.
// Either can clear verification, so retain the immediate-reopen control and
// the actual serial path. On admitted cards we sample before Management SELECT.
const idleMethod = "empty VERIFY after PIV SELECT and serial check (legacy: OTP SELECT and return to PIV), before model check; loss on immediate reopen makes idle-induced loss inconclusive"

type idleReopenSample struct {
	viaOTP   bool
	readAt   time.Time
	response []byte // set only after the guard admits the exclusive handle
}

func idleStatusCommand() []byte { return []byte{0, pivtest.InsVerify, 0, pivtest.KeyPIN, 0} }

var idleTrials = [...]struct {
	name   string
	wait   time.Duration
	closed bool
}{
	{"held_11s", 11 * time.Second, false},
	{"closed_0s", 0, true},
	{"closed_2s", 2 * time.Second, true},
	{"closed_5s", 5 * time.Second, true},
	{"closed_8s", 8 * time.Second, true},
	{"closed_11s", 11 * time.Second, true},
}

func idleWallWait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
	return ctx.Err()
}

func idlePinState(sw uint16, responseBytes int, legacy bool) string {
	switch {
	case responseBytes != 0:
		return "unknown"
	case sw == pivtest.SWOK:
		return "verified"
	case sw == pivtest.SWAuthMethodBlocked || sw == 0x63c0:
		return "blocked"
	case sw&0xfff0 == 0x63c0 || legacy && sw > 0x6300 && sw <= 0x630f:
		return "not_verified"
	default:
		return "unknown"
	}
}

func idleHandleError(s *Session, step string, err error) {
	o := Observation{Step: step}
	s.recordError(&o, err)
	s.result.Observations = append(s.result.Observations, o)
	s.broken = err
}

// Record the response sampled inside the guarded open. Sending another VERIFY
// here could observe a later state, after profile checks switched applets.
func idleReopen(s *Session, g *deviceBackend, name string, start time.Time) ([]byte, uint16, error) {
	var sample idleReopenSample
	c, err := g.connect(s.Reader, smartcard.Exclusive, &sample)
	if err != nil {
		idleHandleError(s, name+".reopen", err)
		return nil, 0, err
	}
	s.Conn = c
	s.Fact(name+"_otp_serial_switch", sample.viaOTP)
	s.result.Volatile[name+"_close_to_status_wall_us"] = sample.readAt.Sub(start).Microseconds()
	n := len(sample.response) - 2 // deviceConn validated the RAPDU
	sw := binary.BigEndian.Uint16(sample.response[n:])
	o := Observation{Step: name + ".after", SW: fmt.Sprintf("%04x", sw), ResponseBytes: n}
	if s.transcript {
		o.CommandHex, o.ResponseHex = hex.EncodeToString(idleStatusCommand()), hex.EncodeToString(sample.response)
	}
	s.result.Observations = append(s.result.Observations, o)
	return sample.response[:n], sw, nil
}

func idleLifecycle(s *Session) {
	g, ok := s.Backend.(*deviceBackend)
	primary, guarded := s.Conn.(*deviceConn)
	if !ok || !guarded || g == nil || primary == nil || !g.valid() || g.reader != s.Reader || !primary.verified || primary.serial != g.serial {
		idleHandleError(s, "connect", ErrGuardRejected)
		return
	}
	s.Fact("idle_scope", idleScope)
	s.Fact("idle_reopen_method", idleMethod)
	wait := idleWallWait
	s.Fact("idle_clock", "monotonic_wall")
	if primary.simulated {
		// fakeyk ignores wall time. Never report an 11-second sleep as an
		// 11-second fake observation without actually advancing its clock.
		clock, ok := g.b.(interface {
			AdvanceReader(string, time.Duration) error
		})
		if !ok {
			s.Unsupported("simulated clock unavailable through this backend")
			return
		}
		s.Fact("idle_clock", "simulated")
		wait = func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return clock.AdvanceReader(s.Reader, d)
		}
	}
	c := lifeCard{s}
	if err := c.at("set_pin").ChangePIN(pivtest.DefaultPIN, lifePIN); err != nil {
		s.Fail("setting synthetic PIN: " + err.Error())
		return
	}
	s.result.Volatile = make(map[string]any)
	for _, trial := range idleTrials {
		if err := c.at(trial.name + ".verify").VerifyPIN(lifePIN); err != nil {
			s.Fail("verifying synthetic PIN: " + err.Error())
			return
		}
		data, sw, err := s.Exchange(trial.name+".before", idleStatusCommand())
		if err != nil {
			return
		}
		if sw != pivtest.SWOK || len(data) != 0 {
			s.Fail(trial.name + ": could not establish a verified PIN baseline")
			return
		}
		if trial.closed {
			err := s.Conn.Close(smartcard.LeaveCard)
			s.Conn = nil // Close consumes the guarded handle even on error.
			if err != nil {
				idleHandleError(s, trial.name+".close", err)
				return
			}
		}
		start := time.Now() // after Close returns, or after the last control APDU
		err = wait(s.ctx, trial.wait)
		s.result.Volatile[trial.name+"_wait_wall_us"] = time.Since(start).Microseconds()
		if s.ctx.Err() != nil {
			s.setStatus("interrupted", "run canceled during idle wait")
			return
		}
		if err != nil {
			idleHandleError(s, trial.name+".wait", err)
			return
		}
		if primary.simulated {
			s.result.Volatile[trial.name+"_advanced_us"] = trial.wait.Microseconds()
		}
		if trial.closed {
			data, sw, err = idleReopen(s, g, trial.name, start)
		} else {
			data, sw, err = s.Exchange(trial.name+".after", idleStatusCommand())
		}
		if err != nil {
			return
		}
		s.Fact(trial.name+"_pin_state", idlePinState(sw, len(data), s.Conn.(*deviceConn).legacyRetries))
	}
}
