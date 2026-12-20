package conformance_test

import (
	"bytes"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// TestHardwareReportParity574FIPS compares fakeyk.Firmware574FIPS with the
// hardware report of a YubiKey 5.7.4 FIPS (testdata/hardware/5.7.4-fips.json),
// replaying every probe that measures the firmware.
func TestHardwareReportParity574FIPS(t *testing.T) {
	runHardwareReportParity(t, hardwareParitySpec{
		fw:   fakeyk.Firmware574FIPS,
		path: "../testdata/hardware/5.7.4-fips.json",
		explicitlyExcluded: map[string]string{
			"H.idle_lifecycle": parityIdleLifecycle,
		},
	})
}

// TestFirmware574FIPSProfileSupplement checks a FIPS rule of
// fakeyk.Firmware574FIPS directly, as hardware measured it
// (P.protected_object): reading the PIN-protected printed information object
// (5FC109) answers SW 6982 before VERIFY, and after VERIFY SW 6985 until the
// PIN, PUK, and management key have all changed, then the stored object.
func TestFirmware574FIPSProfileSupplement(t *testing.T) {
	t.Run("ProtectedObjectGate", func(t *testing.T) {
		yk := fakeTarget(t, fakeyk.Firmware574FIPS, paritySerial, fakeyk.PCSCProfileLinuxPCSCLite).open(t)
		marker := pivtest.EncodeTLV(0x53, []byte("\x01\x0aPIV sample"))
		if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
			t.Fatal(err)
		}
		put := shortAPDU(pivtest.InsPutData, 0x3f, 0xff, append([]byte{0x5c, 0x03, 0x5f, 0xc1, 0x09}, marker...))
		if _, sw, err := yk.Transmit(put); err != nil || sw != pivtest.SWOK {
			t.Fatalf("PUT DATA of 5FC109 with factory credentials = SW %04x, %v, want 9000", sw, err)
		}
		read := func(stage, when string, want uint16) {
			t.Helper()
			data, sw, err := yk.Transmit(probeGetData(pivtest.ObjPrintedInfo))
			if err != nil || sw != want {
				t.Fatalf("%s: GET DATA of 5FC109 %s VERIFY = SW %04x, %v, want %04x", stage, when, sw, err, want)
			}
			if sw == pivtest.SWOK && !bytes.Equal(data, marker) {
				t.Errorf("%s: GET DATA of 5FC109 = %x, want %x", stage, data, marker)
			}
		}
		for _, stage := range []struct {
			name   string
			change func() error
			pin    string
			want   uint16 // after VERIFY
		}{
			{"factory", func() error { return nil }, pivtest.DefaultPIN, pivtest.SWConditionsNotMet},
			{"pin_changed", func() error { return yk.ChangePIN(pivtest.DefaultPIN, testPIN) }, testPIN, pivtest.SWConditionsNotMet},
			{"pin_puk_changed", func() error { return yk.ChangePUK(pivtest.DefaultPUK, testPIN) }, testPIN, pivtest.SWConditionsNotMet},
			{"all_changed", func() error { return yk.SetMgmtKey(pivtest.DefaultMgmtKey, testKey) }, testPIN, pivtest.SWOK},
		} {
			if err := stage.change(); err != nil {
				t.Fatalf("%s: %v", stage.name, err)
			}
			if _, sw, err := yk.Transmit(parityLogout); err != nil || sw != pivtest.SWOK {
				t.Fatalf("%s: LOGOUT = SW %04x, %v, want 9000", stage.name, sw, err)
			}
			read(stage.name, "before", pivtest.SWSecurityStatus)
			if err := yk.VerifyPIN(stage.pin); err != nil {
				t.Fatalf("%s: VerifyPIN: %v", stage.name, err)
			}
			read(stage.name, "after", stage.want)
		}
	})
}
