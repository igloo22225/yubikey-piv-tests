package fakeyk_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// touchGate is a touch function that hands each prompt's context to the test
// and blocks until the test answers it.
type touchGate struct {
	prompts chan context.Context
	answers chan bool
}

func newTouchGate() *touchGate {
	return &touchGate{prompts: make(chan context.Context), answers: make(chan bool)}
}

func (g *touchGate) touch(ctx context.Context) bool {
	g.prompts <- ctx
	return <-g.answers
}

// prompt waits for the touch prompt of the command whose result arrives on
// done, and returns the prompt's context.
func (g *touchGate) prompt(t *testing.T, done <-chan error) context.Context {
	t.Helper()
	select {
	case ctx := <-g.prompts:
		return ctx
	case err := <-done:
		t.Fatalf("command completed without a touch prompt: %v", err)
		return nil
	}
}

// answer runs f, waits for its touch prompt, and answers it with touched.
func (g *touchGate) answer(t *testing.T, f func() error, touched bool) error {
	t.Helper()
	done := touchStart(f)
	g.prompt(t, done)
	g.answers <- touched
	return <-done
}

// noPrompt runs f and fails the test if f prompts for touch, denying the touch.
func (g *touchGate) noPrompt(t *testing.T, f func() error) error {
	t.Helper()
	done := touchStart(f)
	select {
	case err := <-done:
		return err
	case <-g.prompts:
		t.Error("unexpected touch prompt")
		g.answers <- false
		return <-done
	}
}

// touchStart runs f in a new goroutine and returns a channel that receives its
// result.
func touchStart(f func() error) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	return done
}

// touchCard returns a card with firmware fw whose touch prompts go to a new
// touchGate, and a backend exposing it.
func touchCard(t *testing.T, fw *fakeyk.Firmware) (*fakeyk.Card, smartcard.Backend, *touchGate) {
	t.Helper()
	gate := newTouchGate()
	card := fakeyk.NewTest(t, fw, 1, fakeyk.WithTouchFunc(gate.touch))
	return card, fakeyk.NewBackend(card), gate
}

// touchSigner generates a P-256 key with the given policies in slot 9a and
// returns a function that signs with it on yk.
func touchSigner(t *testing.T, yk *pivtest.Conn, pinPolicy, touchPolicy byte) func() error {
	t.Helper()
	pub, err := yk.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgECCP256, pinPolicy, touchPolicy)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("hello"))
	return func() error {
		_, err := yk.Sign(pivtest.SlotAuthentication, pivtest.AlgECCP256, pub, digest[:], "")
		return err
	}
}

func touchWantTouches(t *testing.T, card *fakeyk.Card, want int) {
	t.Helper()
	if got := card.Touches(); got != want {
		t.Errorf("Touches() = %d, want %d", got, want)
	}
}

var touchSW6982 = pivtest.SWError(pivtest.SWSecurityStatus)

// TestBlockingTouchAllow verifies that a touch function blocks each signature
// until it returns true, without holding the card's lock meanwhile.
func TestBlockingTouchAllow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		card, backend, gate := touchCard(t, fakeyk.Firmware571)
		sign := touchSigner(t, openPIV(t, backend, smartcard.Shared, false), pivtest.PINPolicyNever, pivtest.TouchPolicyAlways)
		for i := range 2 {
			done := touchStart(sign)
			gate.prompt(t, done)
			touchWantTouches(t, card, i)
			gate.answers <- true
			if err := <-done; err != nil {
				t.Fatalf("signature %d: %v", i+1, err)
			}
			touchWantTouches(t, card, i+1)
		}
	})
}

// TestBlockingTouchDeny verifies that a touch function returning false fails
// the signature with SW 6982 without counting a touch, that touch still
// precedes the PIN check, and that a denied touch consumes the VERIFY required
// by PINPolicyAlways only on firmwares where every command ages the PIN.
func TestBlockingTouchDeny(t *testing.T) {
	for _, tc := range []struct {
		name string
		fw   *fakeyk.Firmware
		// agesPIN reports whether the denied signature requires another VERIFY.
		agesPIN bool
	}{
		{"Firmware571", fakeyk.Firmware571, false},
		{"Firmware543FIPS", fakeyk.Firmware543FIPS, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				card, backend, gate := touchCard(t, tc.fw)
				yk := openPIV(t, backend, smartcard.Shared, false)
				sign := touchSigner(t, yk, pivtest.PINPolicyAlways, pivtest.TouchPolicyAlways)
				if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
					t.Fatal(err)
				}
				if err := gate.answer(t, sign, false); !errors.Is(err, touchSW6982) {
					t.Errorf("signature with a denied touch: %v, want SW 6982", err)
				}
				touchWantTouches(t, card, 0)

				touches := 0
				if tc.agesPIN {
					// Touch is still checked first, then the aged VERIFY fails.
					if err := gate.answer(t, sign, true); !errors.Is(err, touchSW6982) {
						t.Errorf("signature after a denied touch without another VERIFY: %v, want SW 6982", err)
					}
					touches++
					touchWantTouches(t, card, touches)
					if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
						t.Fatal(err)
					}
				}
				if err := gate.answer(t, sign, true); err != nil {
					t.Errorf("signature after a denied touch: %v", err)
				}
				touches++
				touchWantTouches(t, card, touches)

				// The signature consumed the VERIFY, but touch is still checked first.
				if err := gate.answer(t, sign, true); !errors.Is(err, touchSW6982) {
					t.Errorf("second signature after one VERIFY: %v, want SW 6982", err)
				}
				touches++
				touchWantTouches(t, card, touches)
			})
		})
	}
}

// TestBlockingTouchUnplug verifies that unplugging the card cancels a pending
// touch prompt, wakes connections blocked behind it, and fails the command
// with the removal error whatever the touch function returns.
func TestBlockingTouchUnplug(t *testing.T) {
	for _, touched := range []bool{false, true} {
		t.Run(fmt.Sprintf("touched=%v", touched), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				card, backend, gate := touchCard(t, fakeyk.Firmware571)
				sign := touchSigner(t, openPIV(t, backend, smartcard.Shared, false), pivtest.PINPolicyNever, pivtest.TouchPolicyAlways)
				other := openPIV(t, backend, smartcard.Shared, false)

				done := touchStart(sign)
				ctx := gate.prompt(t, done)
				ping := touchStart(other.Ping)
				synctest.Wait()
				if ctx.Err() != nil {
					t.Errorf("touch context canceled before Unplug: %v", ctx.Err())
				}
				card.Unplug()
				if ctx.Err() == nil {
					t.Error("Unplug did not cancel the touch context")
				}
				wantPCSCCode(t, "GET VERSION blocked behind the touch prompt", <-ping, smartcard.SCardEReaderUnavailable)
				gate.answers <- touched
				wantPCSCCode(t, "signature interrupted by Unplug", <-done, smartcard.SCardEReaderUnavailable)
				touchWantTouches(t, card, 0)
			})
		})
	}
}

// TestBlockingTouchReset verifies that another connection resetting the card
// cancels a pending touch prompt and fails the command with SCardWResetCard.
func TestBlockingTouchReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		card, backend, gate := touchCard(t, fakeyk.Firmware571)
		sign := touchSigner(t, openPIV(t, backend, smartcard.Shared, false), pivtest.PINPolicyNever, pivtest.TouchPolicyAlways)
		other := openPIV(t, backend, smartcard.Shared, false)

		done := touchStart(sign)
		ctx := gate.prompt(t, done)
		if err := other.Close(smartcard.ResetCard); err != nil {
			t.Errorf("Close(ResetCard) during a touch prompt: %v", err)
		}
		if ctx.Err() == nil {
			t.Error("resetting the card did not cancel the touch context")
		}
		gate.answers <- true
		wantPCSCCode(t, "signature interrupted by a reset", <-done, smartcard.SCardWResetCard)
		touchWantTouches(t, card, 0)
	})
}

// TestBlockingTouchBlocksSiblingConn verifies that while a command waits for
// touch, commands and transactions on other shared connections wait for it to
// complete, then succeed.
func TestBlockingTouchBlocksSiblingConn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, backend, gate := touchCard(t, fakeyk.Firmware571)
		sign := touchSigner(t, openPIV(t, backend, smartcard.Shared, false), pivtest.PINPolicyNever, pivtest.TouchPolicyAlways)
		conn2, conn3 := openPIV(t, backend, smartcard.Shared, false), openPIV(t, backend, smartcard.Shared, false)

		done := touchStart(sign)
		gate.prompt(t, done)
		ping := touchStart(conn2.Ping)
		begin := touchStart(conn3.Begin)
		synctest.Wait()
		if len(ping) != 0 || len(begin) != 0 {
			t.Error("another connection ran a command or began a transaction during a touch prompt")
		}
		gate.answers <- true
		if err := <-done; err != nil {
			t.Errorf("signature: %v", err)
		}
		// Begin completes either way, but GET VERSION may wait for its transaction.
		if err := <-begin; err != nil {
			t.Errorf("Begin after the touch: %v", err)
		} else if err := conn3.End(); err != nil {
			t.Errorf("End: %v", err)
		}
		if err := <-ping; err != nil {
			t.Errorf("GET VERSION after the touch: %v", err)
		}
	})
}

// TestBlockingTouchCachedAndAdvance verifies that TouchPolicyCached calls the
// touch function only once the cache expires, and that the cache window starts
// when the touch function returns, even if the clock advanced while it ran.
func TestBlockingTouchCachedAndAdvance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		card, backend, gate := touchCard(t, fakeyk.Firmware571)
		sign := touchSigner(t, openPIV(t, backend, smartcard.Shared, false), pivtest.PINPolicyNever, pivtest.TouchPolicyCached)

		done := touchStart(sign)
		gate.prompt(t, done)
		card.Advance(5 * time.Second)
		gate.answers <- true
		if err := <-done; err != nil {
			t.Fatalf("first signature: %v", err)
		}

		// 10s after the touch completed, 15s after the prompt started.
		card.Advance(10 * time.Second)
		if err := gate.noPrompt(t, sign); err != nil {
			t.Errorf("signature with a cached touch: %v", err)
		}

		// 15s after the last cached signature.
		card.Advance(15 * time.Second)
		if err := gate.answer(t, sign, true); err != nil {
			t.Errorf("signature after the cache expired: %v", err)
		}
		touchWantTouches(t, card, 2)
	})
}

// TestSetTouchClearsTouchFunc verifies that SetTouch removes a touch function
// installed by WithTouchFunc, and that SetTouchFunc replaces and restores
// SetTouch behavior.
func TestSetTouchClearsTouchFunc(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		card, backend, gate := touchCard(t, fakeyk.Firmware571)
		sign := touchSigner(t, openPIV(t, backend, smartcard.Shared, false), pivtest.PINPolicyNever, pivtest.TouchPolicyAlways)

		if err := gate.answer(t, sign, true); err != nil {
			t.Errorf("signature with WithTouchFunc: %v", err)
		}
		card.SetTouch(false)
		if err := gate.noPrompt(t, sign); !errors.Is(err, touchSW6982) {
			t.Errorf("signature after SetTouch(false): %v, want SW 6982", err)
		}
		card.SetTouchFunc(gate.touch)
		if err := gate.answer(t, sign, true); err != nil {
			t.Errorf("signature after SetTouchFunc: %v", err)
		}
		card.SetTouchFunc(nil)
		if err := gate.noPrompt(t, sign); err != nil {
			t.Errorf("signature after SetTouchFunc(nil): %v", err)
		}
		touchWantTouches(t, card, 3)
	})
}
