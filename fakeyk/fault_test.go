package fakeyk_test

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// faultNotTransacted is SCARD_E_NOT_TRANSACTED.
const faultNotTransacted uint32 = 0x80100016

var faultGetVersion = []byte{0x00, pivtest.InsGetVersion, 0x00, 0x00, 0x00}

// openPIV connects to the only reader of b, begins a transaction if begin is
// set, selects PIV, and closes the connection when the test ends.
func openPIV(t *testing.T, b smartcard.Backend, mode smartcard.ShareMode, begin bool) *pivtest.Conn {
	t.Helper()
	readers, err := b.Readers()
	if err != nil || len(readers) != 1 {
		t.Fatalf("Readers() = %q, %v, want one reader", readers, err)
	}
	yk, err := pivtest.Open(b, readers[0], mode, begin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = yk.Close(smartcard.LeaveCard) })
	return yk
}

// pcscCode returns the PC/SC status code carried by err, or 0.
func pcscCode(err error) uint32 {
	var pe smartcard.PCSCErr
	if errors.As(err, &pe) {
		return pe.PCSCCode()
	}
	return 0
}

// wantPCSCCode reports an error unless err carries the PC/SC status code want.
func wantPCSCCode(t *testing.T, what string, err error, want uint32) {
	t.Helper()
	if pcscCode(err) != want {
		t.Errorf("%s: got %v, want PC/SC status 0x%08x", what, err, want)
	}
}

// TestFaultAfterTransmit verifies that a dropped reply still commits the
// command on the card, and that an invalidated connection stays broken while
// new connections work.
func TestFaultAfterTransmit(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card), fakeyk.FaultRule{
		Match:          fakeyk.MatchINS(pivtest.InsPutData),
		Action:         fakeyk.FaultAfterTransmit,
		Err:            fakeyk.ErrFaultNotTransacted,
		InvalidateConn: true,
		StickyErr:      fakeyk.ErrFaultReaderUnavailable,
	})
	id := pivtest.SlotObjectID(0x82)
	want := []byte("committed despite the dropped reply")

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	err := yk.PutObject(pivtest.DefaultMgmtKey, id, want)
	wantPCSCCode(t, "PUT DATA", err, faultNotTransacted)

	stale := yk.Raw()
	_, err = stale.Transmit(faultGetVersion)
	wantPCSCCode(t, "Transmit on the stale connection", err, smartcard.SCardEReaderUnavailable)
	wantPCSCCode(t, "Begin on the stale connection", stale.Begin(), smartcard.SCardEReaderUnavailable)
	wantPCSCCode(t, "End on the stale connection", stale.End(), smartcard.SCardEReaderUnavailable)
	if err := yk.Close(smartcard.LeaveCard); err != nil {
		t.Fatalf("Close on the stale connection: %v", err)
	}

	yk = openPIV(t, fb, smartcard.Exclusive, false)
	if got, err := yk.GetObject(id); err != nil || !bytes.Equal(got, want) {
		t.Errorf("GET DATA after the dropped reply: got %q, %v, want %q", got, err, want)
	}
	if n := fb.Injected(); n != 1 {
		t.Errorf("Injected() = %d, want 1", n)
	}
}

// TestFaultAfterTransmitJoinsInnerError verifies that when the command behind
// a dropped reply fails on the card, the error carries both the rule's PC/SC
// status and the card's failure.
func TestFaultAfterTransmitJoinsInnerError(t *testing.T) {
	const insUnmodeled = 0xee
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card), fakeyk.FaultRule{
		Match:  fakeyk.MatchINS(insUnmodeled),
		Action: fakeyk.FaultAfterTransmit,
		Err:    fakeyk.ErrFaultNotTransacted,
	})

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	_, err := yk.Raw().Transmit([]byte{0x00, insUnmodeled, 0x00, 0x00, 0x00})
	if !errors.Is(err, fakeyk.ErrFaultNotTransacted) {
		t.Errorf("unmodeled command with a dropped reply: %v, want ErrFaultNotTransacted", err)
	}
	if !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("unmodeled command with a dropped reply: %v, want ErrNotModeled", err)
	}
	wantPCSCCode(t, "unmodeled command with a dropped reply", err, faultNotTransacted)
	if n := fb.Injected(); n != 1 {
		t.Errorf("Injected() = %d, want 1", n)
	}
}

// TestFaultAfterTransmitInvalidatesDuringTouch verifies that an InvalidateConn
// rule breaks the connection as it fires: while the faulted command still
// waits for touch on the card, other calls on the same connection already fail
// without reaching the card or releasing the connection's transaction.
func TestFaultAfterTransmitInvalidatesDuringTouch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		card, backend, gate := touchCard(t, fakeyk.Firmware571)
		fb := fakeyk.NewFaultBackend(backend, fakeyk.FaultRule{
			Match:          fakeyk.MatchHeader(pivtest.InsAuthenticate, pivtest.AlgECCP256, pivtest.SlotAuthentication),
			Action:         fakeyk.FaultAfterTransmit,
			Err:            fakeyk.ErrFaultNotTransacted,
			InvalidateConn: true,
			StickyErr:      fakeyk.ErrFaultReaderUnavailable,
		})
		other := openPIV(t, fb, smartcard.Shared, false)
		yk := openPIV(t, fb, smartcard.Shared, true)
		sign := touchSigner(t, yk, pivtest.PINPolicyNever, pivtest.TouchPolicyAlways)
		stale := yk.Raw()

		done := touchStart(sign)
		gate.prompt(t, done)
		if n := fb.Injected(); n != 1 {
			t.Errorf("Injected() during the touch prompt = %d, want 1", n)
		}
		transmit := touchStart(func() error {
			_, err := stale.Transmit(faultGetVersion)
			return err
		})
		end := touchStart(stale.End)
		synctest.Wait()
		if len(transmit) == 0 || len(end) == 0 {
			t.Error("Transmit or End on the invalidated connection waited for the touch prompt")
		}
		gate.answers <- true
		if err := <-done; !errors.Is(err, fakeyk.ErrFaultNotTransacted) {
			t.Errorf("signature: %v, want ErrFaultNotTransacted", err)
		}
		if err := <-transmit; !errors.Is(err, fakeyk.ErrFaultReaderUnavailable) {
			t.Errorf("Transmit during the touch prompt: %v, want ErrFaultReaderUnavailable", err)
		}
		if err := <-end; !errors.Is(err, fakeyk.ErrFaultReaderUnavailable) {
			t.Errorf("End during the touch prompt: %v, want ErrFaultReaderUnavailable", err)
		}
		touchWantTouches(t, card, 1)

		// The failed End kept the transaction, which Close still releases.
		begin := touchStart(other.Begin)
		synctest.Wait()
		if len(begin) != 0 {
			t.Error("another connection began a transaction while the invalidated connection held one")
		}
		if err := yk.Close(smartcard.LeaveCard); err != nil {
			t.Errorf("Close on the invalidated connection: %v", err)
		}
		if err := <-begin; err != nil {
			t.Errorf("Begin after closing the invalidated connection: %v", err)
		} else if err := other.End(); err != nil {
			t.Errorf("End: %v", err)
		}
		if n := fb.Injected(); n != 1 {
			t.Errorf("Injected() = %d, want 1", n)
		}
	})
}

// TestFaultBeforeTransmit verifies that a dropped command never reaches the
// card.
func TestFaultBeforeTransmit(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card), fakeyk.FaultRule{
		Match: fakeyk.MatchINS(pivtest.InsPutData),
		Err:   fakeyk.ErrFaultNotTransacted,
	})
	id := pivtest.SlotObjectID(0x82)

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	err := yk.PutObject(pivtest.DefaultMgmtKey, id, []byte("never stored"))
	wantPCSCCode(t, "PUT DATA", err, faultNotTransacted)
	if got, err := yk.GetObject(id); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("GET DATA after the dropped command: got %q, %v, want ErrNotFound", got, err)
	}
}

// TestFaultAfterAndCount verifies that After skips matching commands and
// Count limits how often a rule fires.
func TestFaultAfterAndCount(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card), fakeyk.FaultRule{
		Match: fakeyk.MatchHeader(pivtest.InsPutData, 0x3f, 0xff),
		After: 1,
		Count: 1,
	})
	ids := []uint32{pivtest.SlotObjectID(0x82), pivtest.SlotObjectID(0x83), pivtest.SlotObjectID(0x84)}

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	for i, id := range ids {
		err := yk.PutObject(pivtest.DefaultMgmtKey, id, []byte{byte(i)})
		if i == 1 {
			wantPCSCCode(t, "PUT DATA #2", err, smartcard.SCardWResetCard)
		} else if err != nil {
			t.Errorf("PUT DATA #%d: %v", i+1, err)
		}
	}
	for i, id := range ids {
		got, err := yk.GetObject(id)
		if i == 1 {
			if !errors.Is(err, pivtest.ErrNotFound) {
				t.Errorf("GET DATA #2: got % x, %v, want ErrNotFound", got, err)
			}
		} else if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
			t.Errorf("GET DATA #%d: got % x, %v, want %02x", i+1, got, err, i)
		}
	}
	if n := fb.Injected(); n != 1 {
		t.Errorf("Injected() = %d, want 1", n)
	}
}

// TestFaultRuleOrderAndExhaustion verifies that the first matching rule owns a
// command even while its After lets it through, that Count limits how often a
// rule fires before it is discarded, and that later matches then reach the
// next rule.
func TestFaultRuleOrderAndExhaustion(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card),
		fakeyk.FaultRule{
			Match: fakeyk.MatchINS(pivtest.InsGetVersion),
			After: 1,
			Count: 2,
			Err:   fakeyk.ErrFaultNotTransacted,
		},
		fakeyk.FaultRule{
			Match: fakeyk.MatchINS(pivtest.InsGetVersion),
			After: 1,
			Count: -1,
		},
	)

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	for i, want := range []error{
		nil,                          // let through by the first rule's After
		fakeyk.ErrFaultNotTransacted, // the first rule fires
		fakeyk.ErrFaultNotTransacted, // the first rule fires and is exhausted
		nil,                          // let through by the second rule's After
		fakeyk.ErrFaultResetCard,     // the second rule fires with the default Err
		fakeyk.ErrFaultResetCard,
	} {
		_, sw, err := yk.Transmit(faultGetVersion)
		switch {
		case want == nil && (err != nil || sw != pivtest.SWOK):
			t.Errorf("GET VERSION #%d: got %04x, %v, want success", i+1, sw, err)
		case want != nil && !errors.Is(err, want):
			t.Errorf("GET VERSION #%d: got %v, want %v", i+1, err, want)
		}
	}
	if n := fb.Injected(); n != 4 {
		t.Errorf("Injected() = %d, want 4", n)
	}
}

// TestFaultTransientResetCard verifies the default error and that a
// single-shot fault leaves the connection usable.
func TestFaultTransientResetCard(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card), fakeyk.FaultRule{
		Match: fakeyk.MatchHeader(pivtest.InsGetVersion, 0x00, 0x00),
	})

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	if _, _, err := yk.Transmit(faultGetVersion); !errors.Is(err, fakeyk.ErrFaultResetCard) {
		t.Errorf("GET VERSION: %v, want ErrFaultResetCard", err)
	}
	for range 2 {
		if ver, sw, err := yk.Transmit(faultGetVersion); err != nil || sw != pivtest.SWOK || len(ver) != 3 {
			t.Errorf("GET VERSION retry: got % x, %04x, %v", ver, sw, err)
		}
	}
	if n := fb.Injected(); n != 1 {
		t.Errorf("Injected() = %d, want 1", n)
	}
}

// TestFaultOnFaultCallback verifies that OnFault runs after the command
// reached the card and may call back into the card and the FaultBackend.
func TestFaultOnFaultCallback(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card))
	var faulted []byte // INS of each faulted command
	fb.AddRule(fakeyk.FaultRule{
		Match:  fakeyk.MatchINS(pivtest.InsPutData),
		Count:  -1,
		Action: fakeyk.FaultAfterTransmit,
		OnFault: func(cmd []byte) {
			faulted = append(faulted, cmd[1])
			card.Unplug()
			fb.ClearRules()
			if n := fb.Injected(); n != 1 {
				t.Errorf("Injected() in OnFault = %d, want 1", n)
			}
		},
	})
	id := pivtest.SlotObjectID(0x82)
	want := []byte("written before the unplug")

	yk := openPIV(t, fb, smartcard.Exclusive, false)
	err := yk.PutObject(pivtest.DefaultMgmtKey, id, want)
	wantPCSCCode(t, "PUT DATA", err, smartcard.SCardWResetCard)
	if !bytes.Equal(faulted, []byte{pivtest.InsPutData}) {
		t.Errorf("OnFault calls: % x, want %02x", faulted, pivtest.InsPutData)
	}
	if readers, err := fb.Readers(); err != nil || len(readers) != 0 {
		t.Errorf("Readers after OnFault unplugged the card: %q, %v", readers, err)
	}
	_, err = yk.Raw().Transmit(faultGetVersion)
	wantPCSCCode(t, "Transmit after unplug", err, smartcard.SCardEReaderUnavailable)
	if err := yk.Close(smartcard.LeaveCard); err != nil {
		t.Fatalf("Close after unplug: %v", err)
	}

	card.Plug()
	yk = openPIV(t, fb, smartcard.Exclusive, false)
	if got, err := yk.GetObject(id); err != nil || !bytes.Equal(got, want) {
		t.Errorf("GET DATA after replug: got %q, %v, want %q", got, err, want)
	}
	if err := yk.PutObject(pivtest.DefaultMgmtKey, id, []byte("after ClearRules")); err != nil {
		t.Errorf("PUT DATA after OnFault cleared the rules: %v", err)
	}
	if len(faulted) != 1 || fb.Injected() != 1 {
		t.Errorf("got %d OnFault calls and Injected() = %d, want 1 and 1", len(faulted), fb.Injected())
	}
}

// TestFaultConcurrent exercises faults on concurrent shared connections while
// rules change, and checks that every injected fault reaches exactly one
// caller and one OnFault call.
func TestFaultConcurrent(t *testing.T) {
	card := fakeyk.NewTest(t, fakeyk.Firmware571, 1)
	var callbacks atomic.Int64
	onFault := func([]byte) { callbacks.Add(1) }
	fb := fakeyk.NewFaultBackend(fakeyk.NewBackend(card), fakeyk.FaultRule{
		Match:   fakeyk.MatchINS(pivtest.InsGetVersion),
		After:   3,
		Count:   -1,
		OnFault: onFault,
	})

	const workers, iters = 8, 50
	var observed atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		yk := openPIV(t, fb, smartcard.Shared, false)
		wg.Go(func() {
			for range iters {
				_, sw, err := yk.Transmit(faultGetVersion)
				switch {
				case pcscCode(err) == smartcard.SCardWResetCard:
					observed.Add(1)
				case err != nil || sw != pivtest.SWOK:
					t.Errorf("GET VERSION: got %04x, %v", sw, err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		for i := range iters {
			fb.AddRule(fakeyk.FaultRule{
				Match:   fakeyk.MatchHeader(pivtest.InsGetVersion, 0x00, 0x00),
				Count:   2,
				Err:     fakeyk.ErrFaultResetCard,
				OnFault: onFault,
			})
			if i%10 == 9 {
				fb.ClearRules()
			}
			_ = fb.Injected()
		}
	})
	wg.Wait()

	n := fb.Injected()
	if got := int(observed.Load()); got != n {
		t.Errorf("callers observed %d faults, Injected() = %d", got, n)
	}
	if got := int(callbacks.Load()); got != n {
		t.Errorf("OnFault called %d times, Injected() = %d", got, n)
	}
}
