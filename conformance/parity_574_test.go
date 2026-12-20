package conformance_test

import (
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// TestHardwareReportParity574 compares fakeyk.Firmware574 with the hardware
// report of a YubiKey 5.7.4 (testdata/hardware/5.7.4.json).
func TestHardwareReportParity574(t *testing.T) {
	runHardwareReportParity(t, hardwareParitySpec{
		fw:   fakeyk.Firmware574,
		path: "../testdata/hardware/5.7.4.json",
		explicitlyExcluded: map[string]string{
			"C.fips_factory_credentials": "skipped on non-FIPS keys: it tests the factory-credential gate of FIPS firmware",
			"H.idle_lifecycle":           parityIdleLifecycle,
		},
	})
}

// TestFirmware574ProfileSupplement checks the Firmware574 rule that
// P.credential_rules measured in testdata/hardware/5.7.4.json directly
// through the PIV interface: CHANGE REFERENCE DATA accepts a 6-character PUK.
func TestFirmware574ProfileSupplement(t *testing.T) {
	t.Run("SixCharacterPUK", func(t *testing.T) {
		yk := fakeTarget(t, fakeyk.Firmware574, paritySerial, fakeyk.PCSCProfileLinuxPCSCLite).connect(t)
		if err := yk.ChangePUK(pivtest.DefaultPUK, "582741"); err != nil {
			t.Fatalf("ChangePUK to a 6-character PUK: %v", err)
		}
		if err := yk.ChangePUK("582741", pivtest.DefaultPUK); err != nil {
			t.Errorf("ChangePUK from the 6-character PUK: %v", err)
		}
	})
}
