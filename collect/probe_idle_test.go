package collect

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func TestIdleLifecycleFake(t *testing.T) {
	p := idleProbes()[0]
	for _, tc := range []struct {
		name string
		fw   *fakeyk.Firmware
		otp  bool
	}{
		{"direct PIV serial", fakeyk.Firmware571, false},
		{"legacy OTP serial", fakeyk.Firmware437, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const serial = 10009
			b := fakeyk.NewBackend(fakeyk.NewTest(t, tc.fw, serial))
			readers, _ := b.Readers()
			g := GuardBackend(b, readers[0], serial)
			r, err := exercise(t.Context(), g, readers[0], p, Options{Transcript: true})
			if err != nil || r.Status != "ok" || r.Facts["idle_clock"] != "simulated" {
				t.Fatalf("exercise: %v %+v", err, r)
			}
			for _, trial := range idleTrials {
				want := "verified"
				if trial.closed && (tc.otp || trial.wait >= 8*time.Second) {
					want = "not_verified"
				}
				if got := r.Facts[trial.name+"_pin_state"]; got != want {
					t.Errorf("%s: %v, want %v", trial.name, got, want)
				}
				if trial.closed && r.Facts[trial.name+"_otp_serial_switch"] != tc.otp {
					t.Errorf("%s: wrong serial path", trial.name)
				}
				if got := r.Volatile[trial.name+"_advanced_us"]; got != trial.wait.Microseconds() {
					t.Errorf("%s: model advanced by %v microseconds", trial.name, got)
				}
				i := slices.IndexFunc(r.Observations, func(o Observation) bool { return o.Step == trial.name+".after" })
				if i < 0 || r.Observations[i].CommandHex != "0020008000" || r.Observations[i].SW != r.Observations[i].ResponseHex {
					t.Errorf("%s: missing empty VERIFY observation", trial.name)
				}
			}
			// A leaked exclusive handle would prevent the real cleanup routine
			// from opening this reader and restoring its credentials.
			if err := ResetPIV(g, readers[0]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// This wire clears verification on every Management SELECT; only the sample
// taken before the model check can see a retained PIN. It has no idle timer.
type idleWire struct {
	deviceWire
	closed   []smartcard.Disposition
	onReopen func(*idleWire)
}

func newIdleWire() *idleWire {
	w := &idleWire{deviceWire: deviceWire{serial: 71}}
	var verified bool
	w.reply = func(cmd []byte) ([]byte, error) {
		switch cmd[1] {
		case 0xfd:
			return []byte{5, 7, 1, 0x90, 0}, nil
		case 0x1d:
			return []byte{3, 4, 1, 2, 0x90, 0}, nil
		case 0xa4:
			if string(cmd[5:]) == deviceManagement {
				verified = false
			}
		case 0x20:
			if bytes.Equal(cmd, idleStatusCommand()) {
				if !verified {
					return []byte{0x63, 0xc3}, nil
				}
			} else if len(cmd) == 13 && string(cmd[5:]) == lifePIN {
				verified = true
			}
		}
		return nil, nil
	}
	return w
}

func (w *idleWire) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	if w.connects != len(w.closed) {
		return nil, errors.New("exclusive handle still open")
	}
	if _, err := w.deviceWire.Connect(reader, mode); err != nil {
		return nil, err
	}
	if w.connects == 2 && w.onReopen != nil {
		w.onReopen(w)
	}
	return w, nil
}

func (w *idleWire) Close(d smartcard.Disposition) error {
	w.closed = append(w.closed, d)
	return nil
}

func TestIdleLifecycleSamplesBeforeModelCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newIdleWire()
		baseReply := w.reply
		w.reply = func(cmd []byte) ([]byte, error) {
			if cmd[1] == 0x1d {
				time.Sleep(500 * time.Millisecond) // must not count as idle time
			}
			return baseReply(cmd)
		}
		r, err := exercise(t.Context(), guardForSource("hardware", w, "test", w.serial), "test", idleProbes()[0], Options{})
		if err != nil || r.Status != "ok" || r.Facts["idle_clock"] != "monotonic_wall" {
			t.Fatalf("exercise: %v %+v", err, r)
		}
		for _, trial := range idleTrials {
			if r.Facts[trial.name+"_pin_state"] != "verified" || r.Volatile[trial.name+"_wait_wall_us"] != trial.wait.Microseconds() {
				t.Errorf("%s: wrong state or elapsed wait", trial.name)
			}
			if trial.closed && r.Volatile[trial.name+"_close_to_status_wall_us"] != trial.wait.Microseconds() {
				t.Errorf("%s: close-to-status timing includes model checks", trial.name)
			}
		}
		if w.connects != len(idleTrials) || len(w.closed) != w.connects || w.closed[len(w.closed)-1] != smartcard.ResetCard {
			t.Fatalf("connects %d, closes %v", w.connects, w.closed)
		}
		for _, d := range w.closed[:len(w.closed)-1] {
			if d != smartcard.LeaveCard {
				t.Fatal("last handle not closed with LeaveCard")
			}
		}
	})
}

func TestIdleLifecycleCancellation(t *testing.T) {
	for _, tc := range []struct {
		when   time.Duration
		closes []smartcard.Disposition
	}{
		{time.Second, []smartcard.Disposition{smartcard.ResetCard}},                           // held open
		{12 * time.Second, []smartcard.Disposition{smartcard.LeaveCard, smartcard.LeaveCard}}, // all closed
	} {
		t.Run(tc.when.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newIdleWire()
				ctx, cancel := context.WithTimeout(t.Context(), tc.when)
				defer cancel()
				r, err := exercise(ctx, GuardBackend(w, "test", w.serial), "test", idleProbes()[0], Options{})
				if err != nil || r.Status != "interrupted" || !slices.Equal(w.closed, tc.closes) || w.connects != len(w.closed) {
					t.Fatalf("err %v, status %s, connects %d, closes %v", err, r.Status, w.connects, w.closed)
				}
			})
		})
	}
}

// A reopened handle must pass both the serial check and the model check
// before its sample is published. A swapped card sees only identification.
func TestIdleLifecycleReopenFaults(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fault func(*idleWire)
		after []byte // INS sequence on the reopened card; nil = not pinned
	}{
		{"swapped_card", func(w *idleWire) { w.serial++ }, []byte{0xa4, 0xf8}},
		{"unknown_model", func(w *idleWire) {
			goodReply := w.reply
			w.reply = func(cmd []byte) ([]byte, error) {
				if cmd[1] == 0x1d {
					return []byte{3, 4, 1, 0, 0x90, 0}, nil // unknown form factor
				}
				return goodReply(cmd)
			}
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newIdleWire()
				var split int
				w.onReopen = func(w *idleWire) { split = len(w.seen); tc.fault(w) }
				r, err := exercise(t.Context(), GuardBackend(w, "test", w.serial), "test", idleProbes()[0], Options{})
				if !errors.Is(err, ErrGuardRejected) || r.Status != "guard_rejected" || w.connects != len(w.closed) {
					t.Fatalf("%v, %+v, closes %v", err, r, w.closed)
				}
				if r.Facts["closed_0s_pin_state"] != nil || slices.ContainsFunc(r.Observations, func(o Observation) bool { return o.Step == "closed_0s.after" }) {
					t.Fatal("published sample from a rejected reopen")
				}
				if tc.after == nil {
					return
				}
				after := w.seen[split:]
				if !slices.EqualFunc(after, tc.after, func(cmd []byte, ins byte) bool { return cmd[1] == ins }) {
					t.Fatalf("commands on reopened card %x", after)
				}
			})
		})
	}
}

func TestIdleRunRestoresPINOnCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const serial = 7310
		// An opaque wrapper triggers the normal model admission and wall-clock
		// path. synctest advances the wait, and all commands remain in memory.
		b := struct{ smartcard.Backend }{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, serial))}
		readers, _ := b.Readers()
		r := NewReport("fake", DeviceInfo{Firmware: "4.3.7", Reader: readers[0], Serial: serial})
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		err := Run(ctx, b, r, Options{Only: []string{"H.idle_lifecycle"}, ConfirmReset: serial})
		if !errors.Is(err, context.DeadlineExceeded) || r.Probes["H.idle_lifecycle"].Status != "interrupted" || r.ActiveProbe != "" || r.Cleanup != "factory_reset" {
			t.Fatalf("interrupted run: %v, %+v", err, r)
		}
		c, err := GuardBackend(b, readers[0], serial).Connect(readers[0], smartcard.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(smartcard.ResetCard)
		if err := pivtest.New(c).VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Fatalf("factory PIN not restored: %v", err)
		}
	})
}
