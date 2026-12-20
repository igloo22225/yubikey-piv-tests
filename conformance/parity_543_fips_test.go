package conformance_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// TestHardwareReportParity543FIPS compares fakeyk.Firmware543FIPS with the
// hardware report of a YubiKey 5.4.3 FIPS (testdata/hardware/5.4.3-fips.json).
func TestHardwareReportParity543FIPS(t *testing.T) {
	runHardwareReportParity(t, hardwareParitySpec{
		fw:   fakeyk.Firmware543FIPS,
		path: "../testdata/hardware/5.4.3-fips.json",
		explicitlyExcluded: map[string]string{
			"C.fips_factory_credentials": "skipped on FIPS firmware before 5.7, where P.provisioning and P.protected_object measure that the factory-credential gate is absent",
			"H.idle_lifecycle":           parityIdleLifecycle,
		},
	})
}

// TestFirmware543FIPSSpecifics checks what sets fakeyk.Firmware543FIPS apart
// from the other profiles, with the content that its hardware report keeps
// only as lengths and private captures showed: the exact SELECT OTP response.
// It also checks the single-page READ CONFIG, RESET refused unless both the
// PIN and the PUK are blocked, and the fragile object trials completing
// without a crash and followed by a successful RESET.
func TestFirmware543FIPSSpecifics(t *testing.T) {
	const serial = 12345678
	open := func(t *testing.T) *pivtest.Conn {
		t.Helper()
		// fakeTarget fails the test if the card crashes (fakeyk.ErrCrashed).
		return fakeTarget(t, fakeyk.Firmware543FIPS, serial, fakeyk.PCSCProfileLinuxPCSCLite).connect(t)
	}

	t.Run("SelectApplications", func(t *testing.T) {
		yk := open(t)
		for _, tc := range []struct {
			name   string
			aid    []byte
			size   int
			prefix []byte
		}{
			// The version, then the OTP status: program sequence 01 and touch
			// level 01 00.
			{"OTP", pivtest.AIDOTP, 6, []byte{0x05, 0x04, 0x03, 0x01, 0x01, 0x00}},
			{"OpenPGP", pivtest.AIDOpenPGP, 0, nil},
		} {
			if data, sw, err := yk.SelectApplet(tc.aid); err != nil || sw != pivtest.SWOK || len(data) != tc.size || !bytes.HasPrefix(data, tc.prefix) {
				t.Errorf("SELECT %s = %x, SW %04x, %v, want %d bytes starting with %x, SW 9000", tc.name, data, sw, err, tc.size, tc.prefix)
			}
		}
	})

	t.Run("ReadConfig", func(t *testing.T) {
		yk := open(t)
		if _, err := yk.SelectManagement(); err != nil {
			t.Fatal(err)
		}
		// Every page is the same 14 bytes of TLVs: unlike page 0 of paged
		// firmware, without the more-data tag (10).
		want := slices.Concat([]byte{14},
			[]byte{0x02, 0x04, 0x00, 0xbc, 0x61, 0x4e}, // serial number (12345678)
			[]byte{0x04, 0x01, 0x84},                   // form factor: USB-C nano, FIPS
			[]byte{0x05, 0x03, 0x05, 0x04, 0x03},       // firmware version
		)
		for page := range byte(4) {
			if data, sw, err := yk.ReadConfig(page); err != nil || sw != pivtest.SWOK || !bytes.Equal(data, want) {
				t.Errorf("READ CONFIG page %d = %x, SW %04x, %v, want %x, SW 9000", page, data, sw, err, want)
			}
		}
	})

	t.Run("Reset", func(t *testing.T) {
		yk := open(t)
		if err := yk.ChangePIN(pivtest.DefaultPIN, testPIN); err != nil {
			t.Fatal(err)
		}
		if _, sw, err := yk.Transmit(shortAPDU(pivtest.InsReset, 0x00, 0x00, nil)); err != nil || sw != pivtest.SWConditionsNotMet {
			t.Errorf("RESET with the PIN and PUK unblocked = SW %04x, %v, want 6985", sw, err)
		}
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Errorf("VerifyPIN with the PIN kept by the refused RESET: %v", err)
		}
		// Reset blocks the PIN and the PUK, then sends RESET.
		if err := yk.Reset(); err != nil {
			t.Fatalf("RESET with the PIN and PUK blocked: %v", err)
		}
		if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Errorf("VerifyPIN with the factory PIN after RESET: %v", err)
		}
	})

	// The fragile object trials (G.fragile_*): an older 134-byte object A
	// and a newer 3000-byte object B, then A overwritten or deleted.
	for _, op := range []string{"Overwrite", "Delete"} {
		t.Run("FragileObject"+op, func(t *testing.T) {
			yk := open(t)
			older, newer := patternedValue(0xa0, 134), patternedValue(0xb0, 3000)
			if err := yk.PutObject(pivtest.DefaultMgmtKey, parityScratch, older); err != nil {
				t.Fatal(err)
			}
			if err := yk.PutObject(nil, parityNewer, newer); err != nil {
				t.Fatal(err)
			}
			var replacement []byte // nil after a delete: A is absent
			var err error
			if op == "Overwrite" {
				replacement = patternedValue(0xa1, 200)
				err = yk.PutObject(nil, parityScratch, replacement)
			} else {
				err = yk.DeleteObject(nil, parityScratch)
			}
			if err != nil {
				t.Fatalf("%s of object A with a 3000-byte newer object: %v", op, err)
			}
			wantStoredObject(t, yk, op+" of object A", parityScratch, replacement)
			wantStoredObject(t, yk, op+" of object A", parityNewer, newer)
			// Hardware reset PIV after each trial (post_trial_reset).
			if err := yk.Reset(); err != nil {
				t.Errorf("RESET after the %s: %v", op, err)
			}
		})
	}
}
