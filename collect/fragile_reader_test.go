package collect

import (
	"errors"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

type renumberedReader struct {
	smartcard.Backend
	names []string
	atr   byte
}

func (r *renumberedReader) Readers() ([]string, error) { return r.names, nil }
func (r *renumberedReader) Connect(name string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	if name != r.names[0] || mode != smartcard.Exclusive {
		return nil, errors.New("unexpected reader or sharing mode")
	}
	inner, err := r.Backend.Readers()
	if err != nil {
		return nil, err
	}
	c, err := r.Backend.Connect(inner[0], mode)
	if err != nil {
		return nil, err
	}
	return renumberedHandle{c, r.atr}, nil
}

type renumberedHandle struct {
	smartcard.Conn
	atr byte
}

func (c renumberedHandle) CardInfo() (smartcard.CardInfo, error) {
	return smartcard.CardInfo{ATR: []byte{0x3b, c.atr}, Protocol: "T=1", Stack: "pcsc-lite", BuildVersion: "2.3.3"}, nil
}

func TestFragileReaderRenumbering(t *testing.T) {
	const original, changed = "Yubico YubiKey 00 00", "Yubico YubiKey 01 00"
	const serial = 42
	r := &renumberedReader{fakeyk.NewBackend(fakeyk.New(fakeyk.Firmware574, serial)), []string{original}, 1}
	g := guardForSource("hardware", r, original, serial)
	initial, err := Inspect("hardware", g, original, serial)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BindFragileHardware(g, initial, initial)
	if err != nil {
		t.Fatal(err)
	}
	f := b.(*deviceBackend)
	r.atr = 2
	if _, err := f.fragileReconnect(); !errors.Is(err, ErrGuardRejected) {
		t.Fatal("wrong ATR using unchanged reader name", err)
	}
	r.atr = 1
	r.names = []string{changed, "Yubico YubiKey 02 00"}
	if _, err := f.fragileReconnect(); !errors.Is(err, ErrGuardRejected) {
		t.Fatal("ambiguous rename", err)
	}
	r.names = []string{changed}
	r.atr = 2
	if _, err := f.fragileReconnect(); !errors.Is(err, ErrGuardRejected) {
		t.Fatal("wrong ATR", err)
	}
	r.atr = 1
	oldBackend := r.Backend
	r.Backend = fakeyk.NewBackend(fakeyk.New(fakeyk.Firmware574, serial+1))
	if _, err := f.fragileReconnect(); err == nil || f.activeReaderName() != original {
		t.Fatal("followed wrong serial")
	}
	r.Backend = oldBackend
	c, err := f.fragileReconnect()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(smartcard.LeaveCard); err != nil {
		t.Fatal(err)
	}
	if f.activeReaderName() != changed {
		t.Fatal("did not follow verified same device")
	}
	// A new process discovers the new instance name. Its observation can
	// bind the original checkpoint; the original run provenance stays intact.
	g2 := guardForSource("hardware", r, changed, serial)
	reopened, err := Inspect("hardware", g2, changed, serial)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BindFragileHardware(g2, initial, reopened); err != nil || initial.Device.Reader != original {
		t.Fatalf("renamed checkpoint: %v", err)
	}
	reopened.Device.FIPS = !reopened.Device.FIPS
	if _, err := BindFragileHardware(g2, initial, reopened); err == nil {
		t.Fatal("ignored edition mismatch on resume")
	}
	if _, err := g.Connect(original, smartcard.Exclusive); err == nil {
		t.Fatal("ordinary backend followed rename")
	}
	for _, bad := range []string{"Yubico YubiKey 01 01", "Other 01 00", "Yubico YubiKey xx 00"} {
		if sameFragileReader(original, bad) {
			t.Fatalf("unexpected allowed rename: %q", bad)
		}
	}
}
