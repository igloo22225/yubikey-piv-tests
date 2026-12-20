package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// This backend deliberately accepts arbitrary instructions. Rejection must
// be by the guard, before transmission, not by a helpful simulated applet.
type deviceWire struct {
	serial           uint32
	connects, closes int
	seen             [][]byte
	reply            func([]byte) ([]byte, error)
}

func (w *deviceWire) Readers() ([]string, error) { return []string{"test"}, nil }
func (w *deviceWire) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	if reader != "test" || mode != smartcard.Exclusive {
		return nil, errors.New("bad test connection")
	}
	w.connects++
	return w, nil
}
func (*deviceWire) Begin() error                        { return nil }
func (*deviceWire) End() error                          { return nil }
func (w *deviceWire) Close(smartcard.Disposition) error { w.closes++; return nil }
func (w *deviceWire) Transmit(cmd []byte) ([]byte, error) {
	w.seen = append(w.seen, bytes.Clone(cmd))
	if w.reply != nil {
		if r, e := w.reply(cmd); r != nil || e != nil {
			return r, e
		}
	}
	if cmd[1] == 0xf8 {
		return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint32(nil, w.serial), 0x9000), nil
	}
	if cmd[1] == 0xfd {
		return []byte{4, 3, 7, 0x90, 0}, nil
	}
	return []byte{0x90, 0}, nil
}

func deviceTestHandle(t *testing.T) (*deviceWire, smartcard.Conn) {
	t.Helper()
	w := &deviceWire{serial: 1}
	c, err := GuardBackend(w, "test", 1).Connect("test", smartcard.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(smartcard.LeaveCard) })
	return w, c
}

func mustGuardRefuse(t *testing.T, w *deviceWire, c smartcard.Conn, cmd []byte) {
	t.Helper()
	n := len(w.seen)
	if _, err := c.Transmit(cmd); !errors.Is(err, ErrGuardRejected) || len(w.seen) != n {
		t.Fatalf("APDU %x: error %v; forwarded %t", cmd, err, len(w.seen) != n)
	}
}

func TestDeviceDangerousAPDUs(t *testing.T) {
	w, c := deviceTestHandle(t)
	for _, cmd := range [][]byte{
		nil, {0, 0xff}, {0x80, 0x1c, 0, 0, 0}, {0, 0x1c, 0, 0, 0}, {0, 0x1f, 0, 0, 0},
		{0, 0xf6, 0x82, 0xf9}, {0, 0xf6, 0xf9, 0x82}, {0, 0xf6, 0xff, 0xf9},
		{0, 0x47, 0, 0xf9}, {0, 0xfe, 0x11, 0xf9}, {0x10, 0xfe, 0x11, 0xf9},
		{0, 0x87, 0x11, 0xf9}, {0x01, 0xfb, 0, 0, 0}, {0x10, 0x20, 0, 0x80, 1, 0},
		{0, 0xdb, 0x3f, 0xff, 7, 0x5c, 3, 0x5f, 0xff, 1, 0x53, 0},
		{0, 0xdb, 0x3f, 0xff, 8, 0x5c, 0x81, 3, 0x5f, 0xff, 1, 0x53, 0},
		{0, 0xdb, 0x3f, 0xff, 0, 0, 7, 0x5c, 3, 0x5f, 0xff, 1, 0x53, 0},
		{0x10, 0xdb, 0x3f, 0xff, 2, 0x5c, 3},
		{0, 0xdb, 0x3f, 0xff, 12, 0x5c, 3, 0x5f, 0xa1, 0xff, 0x53, 0, 0x5c, 3, 0x5f, 0xff, 1},
		{0, 0x24, 0, 0x81, 0, 0x80}, {0, 0xfa, 0, 0, 0}, {0, 0xf6, 0x84, 0x82, 0},
		{0, 0xa4, 4, 0, 6, 0xa0, 0, 0, 3, 8, 0x99},
	} {
		mustGuardRefuse(t, w, c, cmd)
	}
	for _, aid := range []string{deviceManagement, deviceOTP, "\xd2\x76\x00\x01\x24\x01"} {
		if err := selectDeviceApplet(c.(*deviceConn), aid); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range [][]byte{{0, 0xfb, 0, 0, 0}, {0, 0x1c, 0, 0, 0}, {0, 1, 1, 0, 0}, {0, 0x20, 0, 0x80, 0}, {0, 0xf6, 0xff, 0x83}} {
			mustGuardRefuse(t, w, c, cmd)
		}
	}
}

func TestDeviceChain(t *testing.T) {
	start := []byte{0x10, 0xdb, 0x3f, 0xff, 7, 0x5c, 3, 0x5f, 0xa1, 0xff, 0x53, 5}
	for _, cmd := range [][]byte{{0, 0xdb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xff, 1}, {0x10, 0xdb, 0x3f, 0xff, 1, 0x5c}, {0, 0xdb, 0, 0, 5, 1, 2, 3, 4, 5}, {0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8}, {0, 0x87, 0x11, 0x9a}, {0x10, 0xdb, 0x3f, 0xff, 5, 1, 2, 3, 4, 5}} {
		w, c := deviceTestHandle(t)
		if _, err := c.Transmit(start); err != nil {
			t.Fatal(err)
		}
		mustGuardRefuse(t, w, c, cmd)
		mustGuardRefuse(t, w, c, []byte{0, 0xfb, 0, 0, 0})
	}
	w, c := deviceTestHandle(t)
	for _, cmd := range [][]byte{start, {0x10, 0xdb, 0x3f, 0xff, 1, 5}, {0, 0xdb, 0x3f, 0xff, 4, 1, 2, 3, 4}} {
		if _, err := c.Transmit(cmd); err != nil {
			t.Fatal(err)
		}
	}
	// A good chain does not authorize a different next command.
	mustGuardRefuse(t, w, c, []byte{0, 0xdb, 0x3f, 0xff, 7, 0x5c, 3, 0x5f, 0xff, 1, 0x53, 0})
}

func TestDevicePinningAndSwap(t *testing.T) {
	w := &deviceWire{serial: 5}
	b := GuardBackend(w, "test", 5)
	for _, r := range []string{"test\x00other", "test2", ""} {
		if _, err := b.Connect(r, smartcard.Exclusive); err == nil {
			t.Fatal("accepted wrong reader")
		}
	}
	if _, err := b.Connect("test", smartcard.Shared); err == nil || w.connects != 0 {
		t.Fatal("opened unauthorized handle")
	}
	c, err := b.Connect("test", smartcard.Exclusive)
	if err != nil {
		t.Fatal(err)
	}
	w.serial = 6
	if _, err := c.Transmit([]byte{0, 0xf8, 0, 0, 0}); !errors.Is(err, ErrGuardRejected) {
		t.Fatal(err)
	}
	mustGuardRefuse(t, w, c, []byte{0, 0xfb, 0, 0, 0})
	if err := c.Close(smartcard.LeaveCard); err != nil {
		t.Fatal(err)
	}
	w.seen = nil
	if err := ResetPIV(b, "test"); !errors.Is(err, ErrGuardRejected) {
		t.Fatal(err)
	}
	if w.connects != 2 || w.closes != 2 || len(w.seen) != 2 || w.seen[0][1] != 0xa4 || w.seen[1][1] != 0xf8 {
		t.Fatalf("wrong-card exchanges %x, closes %d", w.seen, w.closes)
	}
	if err := ResetPIV(w, "test"); !errors.Is(err, ErrGuardRejected) || w.connects != 2 {
		t.Fatal("accepted raw reset")
	}
}

func TestDeviceDiscoveryAndReset(t *testing.T) {
	legacy := fakeyk.NewTest(t, fakeyk.Firmware437, 10)
	current := fakeyk.NewTest(t, fakeyk.Firmware574FIPS, 11)
	b := fakeyk.NewBackend(legacy, current)
	m, err := discoverReaders(b)
	if err != nil || len(m) != 2 || m[10] == m[11] {
		t.Fatalf("map %v error %v", m, err)
	}
	for serial, r := range m {
		g := GuardBackend(b, r, serial)
		if err := ResetPIV(g, r); err != nil {
			t.Fatal(err)
		}
		c, err := g.Connect(r, smartcard.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		if err := pivtest.New(c).VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(smartcard.LeaveCard); err != nil {
			t.Fatal(err)
		}
	}
	if result, err := discoverReaders(fakeyk.NewBackend(legacy, fakeyk.NewTest(t, fakeyk.Firmware571, 10))); err == nil || result != nil {
		t.Fatalf("accepted duplicate: %v, %v", result, err)
	}
}

func TestDeviceResetFailClosed(t *testing.T) {
	for _, sw := range []uint16{0x63cf, 0x6985, 0x9000, 0x6a80, 0x6101} {
		t.Run(fmt.Sprintf("%04x", sw), func(t *testing.T) {
			w := &deviceWire{serial: 1, reply: func(cmd []byte) ([]byte, error) {
				if cmd[1] == 0x20 {
					return binary.BigEndian.AppendUint16(nil, sw), nil
				}
				return nil, nil
			}}
			if err := ResetPIV(GuardBackend(w, "test", 1), "test"); !errors.Is(err, pivtest.SWError(sw)) {
				t.Fatalf("missing typed status %04x: %v", sw, err)
			}
			for _, cmd := range w.seen {
				if cmd[1] != 0xa4 && cmd[1] != 0xf8 && cmd[1] != 0xfd && cmd[1] != 0x20 {
					t.Fatalf("unexpected APDU %x", cmd)
				}
			}
			if len(w.seen) > 260 || w.closes != 1 {
				t.Fatalf("%d APDUs, %d closes", len(w.seen), w.closes)
			}
		})
	}
}

func TestDevicePUTTargets(t *testing.T) {
	w, c := deviceTestHandle(t)
	ids := []uint32{0x5fc105, 0x5fc10c, 0x5fc121, 0x5fff01, 0x5fa1ff}
	for id := uint32(0x5fc10d); id <= 0x5fc120; id++ {
		ids = append(ids, id)
	}
	for _, id := range ids {
		cmd := []byte{0, 0xdb, 0x3f, 0xff, 7, 0x5c, 3, byte(id >> 16), byte(id >> 8), byte(id), 0x53, 0}
		if id == 0x5fa1ff || id >= 0x5fc10d && id <= 0x5fc120 {
			if _, err := c.Transmit(cmd); err != nil {
				t.Fatalf("%06x: %v", id, err)
			}
		} else {
			mustGuardRefuse(t, w, c, cmd)
		}
	}
}

func TestDeviceNestedGuardSource(t *testing.T) {
	const serial = 321
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware571, serial))
	names, err := b.Readers()
	if err != nil {
		t.Fatal(err)
	}
	r := names[0]
	inner := GuardBackend(b, r, serial)
	nested := struct{ smartcard.Backend }{inner}
	if err := ResetPIV(guardForSource("fake", nested, r, serial), r); err != nil {
		t.Fatal(err)
	}
	// This fake does not model READ CONFIG. Requiring a hardware report
	// upgrades even a previously established fake guard, across wrappers.
	for _, src := range []smartcard.Backend{inner, nested} {
		physical := guardForSource("hardware", src, r, serial)
		if c, err := guardForSource("fake", physical, r, serial).Connect(r, smartcard.Exclusive); err == nil {
			_ = c.Close(smartcard.LeaveCard)
			t.Fatal("hardware safety check was downgraded")
		}
	}
}

// managementWire reports firmware version and answers Management READ CONFIG
// page p with the TLVs page(p). It is an ordinary unmarked backend: hiding
// CardInfo must not bypass the model gate.
func managementWire(serial uint32, version []byte, page func(byte) []byte) *deviceWire {
	return &deviceWire{serial: serial, reply: func(cmd []byte) ([]byte, error) {
		switch cmd[1] {
		case 0xfd:
			return append(bytes.Clone(version), 0x90, 0), nil
		case 0x1d:
			fields := page(cmd[2])
			return append(append([]byte{byte(len(fields))}, fields...), 0x90, 0), nil
		}
		return nil, nil
	}}
}

// mustGateReset admits a connection that restores PIV when allow is set and
// otherwise requires the reset to be refused locally. Either way, only
// identification and configuration reads may reach the card.
func mustGateReset(t *testing.T, w *deviceWire, g smartcard.Backend, allow bool) {
	t.Helper()
	if allow {
		c, err := g.Connect("test", smartcard.Exclusive)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Transmit([]byte{0, 0xfd, 0, 0, 0}); err != nil {
			t.Fatal("PIV was not restored", err)
		}
		if err := c.Close(smartcard.LeaveCard); err != nil {
			t.Fatal(err)
		}
	} else if err := ResetPIV(g, "test"); !errors.Is(err, ErrGuardRejected) {
		t.Fatalf("reset: %v", err)
	}
	for _, cmd := range w.seen {
		switch cmd[1] {
		case 0xa4, 0xf8, 0xfd, 0x1d:
		default:
			t.Fatalf("unsafe APDU %x", cmd)
		}
	}
}

func TestDeviceRejectsSharedCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []byte
		allow  bool
	}{
		{"non_Bio_FIPS", []byte{4, 1, 0x84, 0x18, 2, 0, 0}, true},
		{"Bio_A", []byte{4, 1, 6}, false}, {"Bio_C", []byte{4, 1, 0x87}, false},
		{"missing_factor", nil, false}, {"unknown_factor", []byte{4, 1, 9}, false},
		{"duplicate_factor", []byte{4, 1, 1, 4, 1, 1}, false},
		{"reset_blocked", []byte{4, 1, 1, 0x18, 2, 0, 0x10}, false},
		{"incomplete", []byte{4, 1, 1, 0x18, 2, 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := managementWire(1, []byte{5, 7, 4}, func(byte) []byte { return tc.fields })
			mustGateReset(t, w, GuardBackend(w, "test", 1), tc.allow)
		})
	}
}

func TestDeviceChainedSignatureFixture(t *testing.T) {
	for _, alter := range []bool{false, true} {
		w, c := deviceTestHandle(t)
		fixture := deviceRSARequest(7)
		start := append([]byte{0x10, 0x87, 7, 0x9c, 255}, fixture[:255]...)
		if _, err := c.Transmit(start); err != nil {
			t.Fatal(err)
		}
		last := append([]byte{0, 0x87, 7, 0x9c, byte(len(fixture) - 255)}, fixture[255:]...)
		if alter {
			last[len(last)-1] ^= 1
			mustGuardRefuse(t, w, c, last)
		} else if _, err := c.Transmit(last); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeviceConfigPagination(t *testing.T) {
	for _, tc := range []struct {
		name            string
		announce, final []byte
		pages           []byte
		allow           bool
	}{
		{"complete", []byte{0x10, 1, 3}, nil, []byte{0, 1, 2, 3}, true},
		{"blocked_on_last", []byte{0x10, 1, 3}, []byte{0x18, 2, 0, 0x10}, []byte{0, 1, 2, 3}, false},
		{"too_many", []byte{0x10, 1, 4}, nil, []byte{0}, false},
		{"duplicate", []byte{0x10, 1, 3, 0x10, 1, 0}, nil, []byte{0}, false},
		{"malformed", []byte{0x10, 0}, nil, []byte{0}, false},
		{"unknown_blocker", []byte{0x10, 1, 3}, []byte{0x18, 2, 0, 0x40}, []byte{0, 1, 2, 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := managementWire(19, []byte{0, 0, 1}, func(page byte) []byte {
				switch page {
				case 0:
					return append([]byte{4, 1, 3}, tc.announce...)
				case 3:
					return tc.final
				}
				return nil
			})
			mustGateReset(t, w, guardForSource("hardware", w, "test", 19), tc.allow)
			var pages []byte
			for _, cmd := range w.seen {
				if cmd[1] == 0x1d {
					pages = append(pages, cmd[2])
				}
			}
			if !bytes.Equal(pages, tc.pages) {
				t.Errorf("pages %v, want %v", pages, tc.pages)
			}
		})
	}
}

func TestDeviceLegacyRetries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		codes     []uint16
		wantReset bool
	}{
		{"legacy_countdown", []uint16{0x6302, 0x6301, 0x6300}, true},
		{"explicitly_blocked", []uint16{0x6301, 0x6983}, true},
		{"generic_failure", []uint16{0x6300}, false},
		{"unsupported", []uint16{0x6302, 0x6351}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := map[byte]int{}
			resets := 0
			w := &deviceWire{serial: 8, reply: func(cmd []byte) ([]byte, error) {
				switch cmd[1] {
				case 0x20, 0x24:
					i := idx[cmd[3]]
					if i >= len(tc.codes) {
						t.Fatal("unexpected extra credential attempt")
					}
					idx[cmd[3]]++
					return binary.BigEndian.AppendUint16(nil, tc.codes[i]), nil
				case 0xfb:
					resets++
				}
				return nil, nil
			}}
			err := ResetPIV(GuardBackend(w, "test", 8), "test")
			if tc.wantReset {
				if err != nil || resets != 1 || idx[0x80] != len(tc.codes) || idx[0x81] != len(tc.codes) {
					t.Fatalf("reset %d, attempts %v, err %v", resets, idx, err)
				}
			} else if resets != 0 || idx[0x81] != 0 || !errors.Is(err, pivtest.SWError(tc.codes[len(tc.codes)-1])) {
				t.Fatalf("reset %d, attempts %v, err %v", resets, idx, err)
			}
		})
	}
}
