package collect

import (
	"bytes"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

func TestDeviceProtectedObjectFrame(t *testing.T) {
	const name = "\x01\x0aPIV sample" // Printed Information name TLV
	const selector = "\x5c\x03\x5f\xc1\x09"
	const value = "\x53\x0c" + name
	const header = "\x00\xdb\x3f\xff"
	want := []byte(header + "\x13" + selector + value)
	w, c := deviceTestHandle(t)
	n := len(w.seen)
	if _, err := c.Transmit(protectedObjectWriteCommand()); err != nil {
		t.Fatal(err)
	}
	if len(w.seen) != n+1 || !bytes.Equal(w.seen[n], want) {
		t.Fatalf("forwarded %x, want one frame %x", w.seen[n:], want)
	}

	for _, tc := range []struct{ name, frame string }{
		{"other_object", header + "\x13\x5c\x03\x5f\xc1\x08" + value},
		{"duplicate_selector", header + "\x18" + selector + selector + value},
		{"other_name", header + "\x13" + selector + "\x53\x0c\x01\x0aPIV tamper"},
		{"delete", header + "\x07" + selector + "\x53\x00"},
		{"stored_management_key", header + "\x1b" + selector + "\x53\x14\x88\x12\x89\x10" + "0123456789abcdef"},
		{"wrong_wrapper_length", header + "\x13" + selector + "\x53\x0b" + name},
		{"extended_lc", header + "\x00\x00\x13" + selector + value},
		{"trailing_le", string(want) + "\x00"},
		{"chained", "\x10" + string(want[1:])},
		{"first_fragment", "\x10\xdb\x3f\xff\x07" + selector + "\x53\x0c"},
	} {
		t.Run(tc.name, func(t *testing.T) { mustGuardRefuse(t, w, c, []byte(tc.frame)) })
	}
}

func TestDeviceProtectedObjectRequiresPinnedPIV(t *testing.T) {
	cmd := protectedObjectWriteCommand()
	w := &deviceWire{serial: 1}
	discovery, _, err := identifyReader(w, "test", 0, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	mustGuardRefuse(t, w, discovery, cmd) // PIV selected, serial not pinned
	if err := discovery.Close(smartcard.LeaveCard); err != nil {
		t.Fatal(err)
	}

	w, c := deviceTestHandle(t)
	if err := selectDeviceApplet(c.(*deviceConn), deviceManagement); err != nil {
		t.Fatal(err)
	}
	mustGuardRefuse(t, w, c, cmd)
	// PIV is not established until the SELECT response is complete.
	w.reply = func(cmd []byte) ([]byte, error) {
		if cmd[1] == 0xa4 {
			return []byte{0x61, 1}, nil
		}
		return nil, nil
	}
	if _, err := c.Transmit(idShortCommand(0, 0xa4, 4, 0, []byte(devicePIV))); err != nil {
		t.Fatal(err)
	}
	mustGuardRefuse(t, w, c, cmd)
	if _, err := c.Transmit([]byte{0, 0xc0, 0, 0, 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Transmit(cmd); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceProtectedObjectRefusedAsContinuation(t *testing.T) {
	w, c := deviceTestHandle(t)
	cmd := protectedObjectWriteCommand()
	// Start a legitimate scratch PUT with exactly the fixture's Lc bytes due.
	body := append(storageSelector(storageScratch), 0x53, cmd[4])
	if _, err := c.Transmit(idShortCommand(0x10, pivtest.InsPutData, 0x3f, 0xff, body)); err != nil {
		t.Fatal(err)
	}
	mustGuardRefuse(t, w, c, cmd)
	mustGuardRefuse(t, w, c, cmd) // a rejected continuation requires a fresh handle
}
