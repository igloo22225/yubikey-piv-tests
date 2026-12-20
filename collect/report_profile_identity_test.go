package collect

import (
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
)

func TestRecordedProfileMatchesDeviceLabel(t *testing.T) {
	const serial = 12345678
	for _, fw := range []*fakeyk.Firmware{fakeyk.Firmware437, fakeyk.Firmware574FIPS, fakeyk.Firmware600Beta} {
		t.Run(fw.String(), func(t *testing.T) {
			b := fakeyk.NewBackend(fakeyk.NewTest(t, fw, serial))
			readers, err := b.Readers()
			if err != nil {
				t.Fatal(err)
			}
			r, err := Inspect("fake", b, readers[0], serial)
			if err != nil {
				t.Fatal(err)
			}
			err = Run(t.Context(), b, r, Options{ConfirmReset: serial, Transcript: true, Only: []string{"A.version_serial", "A.read_config", "A.attestation_certificate"}})
			if err != nil {
				t.Fatal(err)
			}
			if fw == fakeyk.Firmware600Beta {
				// Pages 0/1 carry the modeled qualifier and advertise pages 2/3.
				// Supply two valid, zero-length config pages to complete this fixture.
				config := r.Probes["A.read_config"]
				unmodeled := slices.IndexFunc(config.Observations, func(o Observation) bool { return o.Step == "page_2" && o.Failure == "unmodeled" })
				if unmodeled >= 0 {
					restore := r.Probes["A.version_serial"].Observations
					config.Observations = append(config.Observations[:unmodeled],
						Observation{Step: "page_2", CommandHex: "001d020000", SW: "9000", ResponseHex: "009000", ResponseBytes: 1},
						Observation{Step: "page_3", CommandHex: "001d030000", SW: "9000", ResponseHex: "009000", ResponseBytes: 1},
						restore[len(restore)-1])
					config.Status = "ok"
					r.Probes["A.read_config"] = config
				}
			}
			if err := CheckProfileIdentity(r); err != nil {
				t.Fatal(err)
			}
			original := r.Device
			for _, modify := range []func(*DeviceInfo){
				func(d *DeviceInfo) { d.Firmware = "5.0.0" }, func(d *DeviceInfo) { d.FIPS = !d.FIPS }, func(d *DeviceInfo) { d.Serial++ },
			} {
				modify(&r.Device)
				if CheckProfileIdentity(r) == nil {
					t.Fatalf("accepted different identity %+v", r.Device)
				}
				r.Device = original
			}
			p := r.Probes["A.version_serial"]
			p.Observations[0].CommandHex = "00f8000000"
			r.Probes["A.version_serial"] = p
			if CheckProfileIdentity(r) == nil {
				t.Fatal("accepted a serial query as GET VERSION")
			}
		})
	}
}
