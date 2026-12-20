package collect

import (
	"context"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
)

// Exercise the normal guarded entry point. An optional, unmodeled command
// poisons its handle; that must not erase observations from other probes.
func TestIdentityProbesWithGuard(t *testing.T) {
	for _, tc := range []struct {
		fw    *fakeyk.Firmware
		start string
		chunk int
	}{
		{fakeyk.Firmware437, "61ff", 254},
		{fakeyk.Firmware600Beta, "6100", 256},
	} {
		t.Run(tc.fw.String(), func(t *testing.T) {
			const serial = 12345678
			b := fakeyk.NewBackend(fakeyk.NewTest(t, tc.fw, serial))
			readers, err := b.Readers()
			if err != nil || len(readers) != 1 {
				t.Fatalf("fake readers: %v, %v", readers, err)
			}
			r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: tc.fw.String()})
			if err := Run(context.Background(), b, r, Options{ConfirmReset: serial, Only: []string{"A", "B"}}); err != nil {
				t.Fatal(err)
			}
			for id, p := range r.Probes {
				switch p.Status {
				case "ok", "unmodeled", "unsupported", "skipped":
				default:
					t.Errorf("%s: %s: %s", id, p.Status, p.Detail)
				}
			}
			chain := r.Probes["B.response_chaining"]
			if len(chain.Observations) < 2 || chain.Observations[0].SW != tc.start || chain.Observations[0].ResponseBytes != tc.chunk || chain.Observations[len(chain.Observations)-1].SW != "9000" {
				t.Errorf("response boundaries: %+v", chain.Observations)
			}
			if r.Probes["A.objects"].Facts["get_data.5fc121"] == nil || r.Probes["A.metadata"].Facts["ref_95"] == nil {
				t.Error("baseline matrix incomplete")
			}
			if r.Probes["B.discovery.command_chaining"].Facts["matches_unchained"] != true {
				t.Error("Discovery command chain did not reproduce the unchained read")
			}
			if tc.fw == fakeyk.Firmware600Beta && r.Probes["A.read_config"].Facts["page_1.qualified_version"] != "6.0.0" {
				t.Error("missing version qualifier")
			}
		})
	}
}

func TestIdentityBERLengths(t *testing.T) {
	fields, err := idParseTLVs([]byte{0x7f, 0x61, 0x82, 0, 1, 0x7e, 0x5f, 0xc1, 1, 0})
	if err != nil || len(fields) != 2 || fields[0].tag != "7f61" || fields[0].lengthBytes != 3 || fields[1].tag != "5fc101" {
		t.Fatalf("wire structure: %+v, %v", fields, err)
	}
	for _, truncated := range [][]byte{{0x7f}, {0x7f, 0xc1}, {0x53}, {0x53, 0x80}, {0x53, 0x82, 0}, {0x53, 0x82, 1, 0, 0}} {
		if _, err := idParseTLVs(truncated); err == nil {
			t.Errorf("accepted incomplete or indefinite TLV: %x", truncated)
		}
	}
}

func TestReadConfigEmptyBeyondAdvertisedPages(t *testing.T) {
	for _, tc := range []struct {
		advertised byte
		status     string
	}{{1, "ok"}, {2, "error"}} {
		wire := &deviceWire{reply: func(cmd []byte) ([]byte, error) {
			if cmd[1] == 0x1d {
				switch cmd[2] {
				case 0:
					return []byte{3, 0x10, 1, tc.advertised, 0x90, 0}, nil
				case 1:
					return []byte{0, 0x90, 0}, nil
				}
			}
			return []byte{0x90, 0}, nil
		}}
		s := &Session{ctx: t.Context(), Conn: wire, result: ProbeResult{Status: "ok", Facts: map[string]any{}}}
		idReadConfig(s)
		if s.result.Status != tc.status || s.result.Facts["page_3.empty_unadvertised"] != true {
			t.Fatalf("%d advertised: %+v", tc.advertised, s.result)
		}
	}
}
