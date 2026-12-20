package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// TestHardwareReportParity524 compares fakeyk.Firmware524 with the hardware
// report of a YubiKey 5.2.4 (testdata/hardware/5.2.4.json).
func TestHardwareReportParity524(t *testing.T) {
	runHardwareReportParity(t, hardwareParitySpec{
		fw:   fakeyk.Firmware524,
		path: "../testdata/hardware/5.2.4.json",
		explicitlyExcluded: map[string]string{
			"C.fips_factory_credentials": "skipped on non-FIPS keys: it tests the factory-credential gate of FIPS firmware",
			"H.idle_lifecycle":           parityIdleLifecycle,
		},
		// The measured key had an OATH password set, so SELECT OATH answered
		// 28 bytes rather than the 15 of a key without one.
		oathSelectIgnoreLen: true,
	})
}

// TestFirmware524Specifics checks behaviors measured on the YubiKey 5.2.4
// (testdata/hardware/5.2.4.json, probe named in each subtest) that set
// fakeyk.Firmware524 apart from the other profiles.
func TestFirmware524Specifics(t *testing.T) {
	const serial = 12345678
	fw, pcsc := fakeyk.Firmware524, fakeyk.PCSCProfileLinuxPCSCLite
	open := func(t *testing.T) *pivtest.Conn {
		t.Helper()
		return fakeTarget(t, fw, serial, pcsc).open(t)
	}

	// P.wrong_pin: a wrong PIN costs a retry (SW 63C2) but leaves the PIN
	// verified.
	t.Run("WrongPINKeepsVerification", func(t *testing.T) {
		yk := open(t)
		if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
			t.Fatal(err)
		}
		mustAuthError(t, "VerifyPIN with a wrong PIN", yk.VerifyPIN("654321"), 2)
		checkPINStatus(t, yk, "after a wrong PIN", true, 0)
	})

	// A.metadata and E.move_delete: GET METADATA (INS F7) and MOVE KEY and
	// DELETE KEY (INS F6) are unknown instructions, refused with SW 6D00.
	t.Run("UnsupportedInstructions", func(t *testing.T) {
		yk := open(t)
		for _, ref := range []byte{pivtest.KeyPIN, pivtest.KeyPUK, pivtest.KeyManagement} {
			if resp, sw, err := yk.Transmit([]byte{0x00, pivtest.InsGetMetadata, 0x00, ref}); err != nil || sw != pivtest.SWInsNotSupported {
				t.Errorf("GET METADATA %02x = %x, SW %04x, %v, want SW 6D00", ref, resp, sw, err)
			}
		}
		if err := yk.MoveKey(pivtest.DefaultMgmtKey, 0x83, 0x82); !errors.Is(err, pivtest.SWError(pivtest.SWInsNotSupported)) {
			t.Errorf("MoveKey: %v, want SW 6D00", err)
		}
		if err := yk.DeleteKey(nil, 0x82); !errors.Is(err, pivtest.SWError(pivtest.SWInsNotSupported)) {
			t.Errorf("DeleteKey: %v, want SW 6D00", err)
		}
	})

	// A.attestation_certificate: 5FFF01 holds only a 746-byte certificate,
	// whose only extension is the firmware version: no BasicConstraints.
	t.Run("DeviceAttestationCertificate", func(t *testing.T) {
		cert, obj := readDeviceAttestCert(t, open(t))
		if len(cert.Raw) != 746 || !bytes.Equal(obj, pivtest.EncodeTLV(0x70, cert.Raw)) {
			t.Errorf("5FFF01 = %d bytes with a %d-byte certificate, want only the certificate TLV (70) of 746 bytes", len(obj), len(cert.Raw))
		}
		if ext := cert.Extensions; len(ext) != 1 || !ext[0].Id.Equal(oidYubicoFirmwareVersion) || !bytes.Equal(ext[0].Value, []byte{0x05, 0x02, 0x04}) {
			t.Errorf("5FFF01 extensions = %v, want only the firmware version 5.2.4", ext)
		}
	})

	// A.read_config: pages 0 to 3 are the same 47-byte page, with the NFC
	// applications (tags 0D and 0E) and no more-data tag (10). Later pages
	// were not measured.
	t.Run("ReadConfig", func(t *testing.T) {
		yk := open(t)
		if _, err := yk.SelectManagement(); err != nil {
			t.Fatal(err)
		}
		tlvs := slices.Concat(
			pivtest.EncodeTLV(0x01, []byte{0x02, 0x3f}),                         // USB applications supported
			pivtest.EncodeTLV(0x03, []byte{0x02, 0x3b}),                         // USB applications enabled
			pivtest.EncodeTLV(0x02, binary.BigEndian.AppendUint32(nil, serial)), // serial number
			pivtest.EncodeTLV(0x04, []byte{0x01}),                               // form factor: USB-A keychain
			pivtest.EncodeTLV(0x05, []byte{0x05, 0x02, 0x04}),                   // firmware version
			pivtest.EncodeTLV(0x06, []byte{0x00, 0x00}),                         // auto-eject timeout
			pivtest.EncodeTLV(0x07, []byte{0x0f}),                               // challenge-response timeout
			pivtest.EncodeTLV(0x08, []byte{0x00}),                               // device flags
			pivtest.EncodeTLV(0x0d, []byte{0x02, 0x3f}),                         // NFC applications supported
			pivtest.EncodeTLV(0x0e, []byte{0x02, 0x02}),                         // NFC applications enabled
			pivtest.EncodeTLV(0x0a, []byte{0x00}),                               // configuration lock
			pivtest.EncodeTLV(0x0f, []byte{0x00}),                               // IAP detection
		)
		want := append([]byte{byte(len(tlvs))}, tlvs...)
		for page := byte(0); page <= 3; page++ {
			if data, sw, err := yk.ReadConfig(page); err != nil || sw != pivtest.SWOK || len(data) != 47 || !bytes.Equal(data, want) {
				t.Errorf("READ CONFIG page %d = %x, SW %04x, %v, want 47 bytes %x, SW 9000", page, data, sw, err, want)
			}
		}
		if data, sw, err := yk.ReadConfig(4); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("READ CONFIG page 4 = %x, SW %04x, %v, want ErrNotModeled", data, sw, err)
		}
	})

	// G.fragile_delete.2805 and .2806: deleting an older object A is clean
	// while a newer object B has up to 2805 bytes. From 2806 bytes, hardware
	// lost the delete's response (response_lost), which the fake deliberately
	// approximates with fakeyk.ErrCrashed (see fakeyk.Firmware524); either
	// way A is deleted and B stays intact.
	t.Run("FragileObject", func(t *testing.T) {
		for _, tc := range []struct {
			newer   int
			crashes bool
		}{{2805, false}, {2806, true}} {
			t.Run(fmt.Sprint(tc.newer), func(t *testing.T) {
				// Not fakeyk.NewTest, which fails the test on the crash under test.
				backend := fakeyk.NewBackend(fakeyk.New(fw, serial, fakeyk.WithPCSCProfile(pcsc)))
				readers, err := backend.Readers()
				if err != nil {
					t.Fatal(err)
				}
				tg := target{backend: backend, reader: readers[0]}
				yk := parityConnect(t, tg)
				if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
					t.Fatal(err)
				}
				newer := patternedValue(0xb0, tc.newer)
				if err := yk.PutObject(nil, parityScratch, patternedValue(0xa0, 134)); err != nil {
					t.Fatal(err)
				}
				if err := yk.PutObject(nil, parityNewer, newer); err != nil {
					t.Fatal(err)
				}
				err = yk.DeleteObject(nil, parityScratch)
				switch {
				case tc.crashes && !errors.Is(err, fakeyk.ErrCrashed):
					t.Fatalf("deleting A after a %d-byte B: %v, want fakeyk.ErrCrashed", tc.newer, err)
				case !tc.crashes && err != nil:
					t.Fatalf("deleting A after a %d-byte B: %v", tc.newer, err)
				case tc.crashes:
					_ = yk.Close(smartcard.LeaveCard)
					yk = parityConnect(t, tg)
				}
				wantStoredObject(t, yk, "after deleting A", parityScratch, nil)
				wantStoredObject(t, yk, "after deleting A", parityNewer, newer)
			})
		}
	})
}
