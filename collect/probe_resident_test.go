package collect

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const residentTestSerial = 54321

func exerciseResident(t *testing.T, backend smartcard.Backend, p Probe) ProbeResult {
	t.Helper()
	readers, err := backend.Readers()
	if err != nil || len(readers) != 1 {
		t.Fatalf("readers: %v, %v", readers, err)
	}
	r, err := exercise(context.Background(), GuardBackend(backend, readers[0], residentTestSerial), readers[0], p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func checkResidentFacts(t *testing.T, r ProbeResult) {
	t.Helper()
	if r.Status != "ok" {
		t.Fatalf("%s: %s", r.Status, r.Detail)
	}
	public := publicFacts(r.Facts)
	for _, k := range []string{"distinct_generated_keys", "distinct_resident_keys", "signatures_verified_before_storage", "signatures_verified_after_storage"} {
		if public[k] != 24 {
			t.Errorf("public %s = %v, want 24", k, public[k])
		}
	}
	if n, _ := public["payload_lower_bound_bytes"].(int); n <= 0 {
		t.Fatalf("missing verified storage payload: %v", public)
	}
	for _, o := range r.Observations {
		if strings.HasPrefix(o.Step, "slot_") && publicStep(o.Step) == "" {
			t.Errorf("step removed in public report: %s", o.Step)
		}
	}
}

func TestResidentPools(t *testing.T) {
	for _, fw := range []*fakeyk.Firmware{fakeyk.Firmware437, fakeyk.Firmware574FIPS, fakeyk.Firmware600Beta} {
		t.Run(fw.String(), func(t *testing.T) {
			b := fakeyk.NewBackend(fakeyk.NewTest(t, fw, residentTestSerial))
			readers, err := b.Readers()
			if err != nil {
				t.Fatal(err)
			}
			r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: residentTestSerial, Firmware: fw.String()})
			if err := Run(context.Background(), b, r, Options{Only: []string{"E.resident_slots", "E.slot_objects"}, ConfirmReset: residentTestSerial}); err != nil {
				t.Fatal(err)
			}
			pool := r.Probes["E.resident_slots"]
			checkResidentFacts(t, pool)
			pub := RedactReport(r)
			facts := pub.Probes["E.resident_slots"].Facts
			if facts["curve"] != "P-256" || facts["slot_attestations_verified"] != 24 || r.Cleanup != "factory_reset" {
				t.Fatal(facts, r.Cleanup)
			}
			var wantMeta any = 24
			if fw == fakeyk.Firmware437 {
				wantMeta = nil
				if (facts["metadata_refusal_sw"] != "6d00" && facts["metadata_refusal_sw"] != "6a81") || facts["metadata_supported"] != false {
					t.Fatalf("missing observed metadata refusal: %v", facts)
				}
			}
			if facts["slot_metadata_verified"] != wantMeta {
				t.Fatalf("verified metadata count %v, want %v", facts["slot_metadata_verified"], wantMeta)
			}
			objects := pub.Probes["E.slot_objects"]
			if objects.Status != "ok" || objects.Facts["simultaneously_verified_objects"] != 24 || objects.Facts["signatures_verified_after_storage"] != 24 {
				t.Fatalf("slot objects: %s: %s; facts=%v", objects.Status, r.Probes["E.slot_objects"].Detail, objects.Facts)
			}
			for i, slot := range residentSlots {
				if n := objects.Facts[fmt.Sprintf("slot_%02x.object_payload_bytes", slot)]; n != 9+i {
					t.Errorf("slot %02x final payload bytes %v, want %d", slot, n, 9+i)
				}
			}
		})
	}
	// Use a profile whose RSA generation is still unmodeled. The measured
	// 5.7.4 profiles now implement it, so cannot exercise this error path.
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, residentTestSerial))
	r := exerciseResident(t, b, residentProbes()[1])
	if r.Status != "unmodeled" || r.Facts["payload_lower_bound_bytes"] != nil {
		t.Fatalf("RSA on fakeyk: %s, %v", r.Status, r.Facts)
	}
}

// 5.2.4 refuses RSA-4096 and RSA-3072 GENERATE with 6A80 and supports RSA-2048.
func TestResidentRSACapacity(t *testing.T) {
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware524, residentTestSerial))
	r := exerciseResident(t, b, residentProbes()[1])
	checkResidentFacts(t, r)
	if r.Facts["modulus_bits"] != 2048 || r.Facts["public_exponent"] != 65537 || r.Facts["rsa_4096_generate_refusal_sw"] != "6a80" || r.Facts["rsa_3072_generate_refusal_sw"] != "6a80" {
		t.Fatal(r.Facts)
	}
}

// Simulate a card using the wrong resident key after a storage write. All
// sign commands succeed on the wire and return genuine ECDSA signatures.
type residentSwapConn struct {
	smartcard.Conn
	stored bool
}

func (c *residentSwapConn) Transmit(cmd []byte) ([]byte, error) {
	if cmd[1] == pivtest.InsPutData {
		c.stored = true
	}
	if c.stored && cmd[1] == pivtest.InsAuthenticate && cmd[3] == pivtest.SlotSignature {
		cmd = bytes.Clone(cmd)
		cmd[3] = pivtest.SlotAuthentication
	}
	return c.Conn.Transmit(cmd)
}

func TestResidentSlotBindingAfterStorage(t *testing.T) {
	p := residentProbes()[0]
	run := p.Run
	p.Run = func(s *Session) {
		s.Conn = &residentSwapConn{Conn: s.Conn}
		run(s)
	}
	b := fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, residentTestSerial))
	r := exerciseResident(t, b, p)
	if r.Status != "error" || !strings.Contains(r.Detail, "signature verification failed") || r.Facts["signatures_verified_before_storage"] != 24 || r.Facts["signatures_verified_after_storage"] != 1 {
		t.Fatalf("slot binding: %s: %s; facts=%v", r.Status, r.Detail, r.Facts)
	}
}

func TestResidentGuardLimits(t *testing.T) {
	w, c := deviceTestHandle(t)
	for _, slot := range []byte{0x81, 0x96, 0x99, 0x9b, 0xf9} {
		mustGuardRefuse(t, w, c, []byte{0, 0x47, 0, slot, 11, 0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 2, 0xab, 1, 1})
		mustGuardRefuse(t, w, c, append([]byte{0x10, 0x87, 7, slot, 255}, deviceRSARequest(7)[:255]...))
	}
	// Extra retired slots don't acquire other existing lifecycle permissions.
	const slot = 0x95
	for _, alg := range []byte{0x06, pivtest.AlgEd25519, pivtest.AlgECCP384} {
		mustGuardRefuse(t, w, c, []byte{0, 0x47, 0, slot, 11, 0xac, 9, 0x80, 1, alg, 0xaa, 1, 2, 0xab, 1, 1})
	}
	mustGuardRefuse(t, w, c, []byte{0, 0xf9, 0xf9, 0, 0})
	digest := residentDigest(slot, "before_storage")
	body := pivtest.EncodeTLV(0x7c, append([]byte{0x82, 0}, pivtest.EncodeTLV(0x81, digest[:])...))
	cmd := append([]byte{0, 0x87, 0x11, slot, byte(len(body))}, body...)
	if _, err := c.Transmit(cmd); err != nil {
		t.Fatal(err)
	}
	cmd[len(cmd)-1] ^= 1
	mustGuardRefuse(t, w, c, cmd)
	for _, alg := range []byte{7, 5, 0x16} {
		t.Run(fmt.Sprintf("changed_RSA_%02x_suffix", alg), func(t *testing.T) {
			w, c := deviceTestHandle(t)
			fixture := deviceRSARequest(alg)
			if _, err := c.Transmit(append([]byte{0x10, 0x87, alg, slot, 255}, fixture[:255]...)); err != nil {
				t.Fatal(err)
			}
			bad := []byte{0x10, 0x87, alg, slot, 1, fixture[255] ^ 1}
			mustGuardRefuse(t, w, c, bad)
		})
	}
}

func TestResidentOrdinaryCertificateWrites(t *testing.T) {
	w, c := deviceTestHandle(t)
	for _, slot := range []byte{0x9a, 0x9c, 0x9d, 0x9e} {
		read := idShortCommand(0, pivtest.InsGetData, 0x3f, 0xff, storageSelector(pivtest.SlotObjectID(slot)))
		put := residentObjectCommand(slot)
		mustGuardRefuse(t, w, c, put)
		w.reply = func(cmd []byte) ([]byte, error) {
			if bytes.Equal(cmd, read) {
				return []byte{0x6a, 0x82}, nil
			}
			return nil, nil
		}
		for _, index := range []int{0, 1, 2, 3, 4, 9, len(put) - 1} {
			if _, err := c.Transmit(read); err != nil {
				t.Fatal(err)
			}
			bad := bytes.Clone(put)
			bad[index] ^= 1
			mustGuardRefuse(t, w, c, bad)
			mustGuardRefuse(t, w, c, put) // the failed attempt consumed the absent read
		}
		if _, err := c.Transmit(read); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Transmit(put); err != nil {
			t.Fatal(err)
		}
		mustGuardRefuse(t, w, c, put) // no replay/overwrite
	}
}
