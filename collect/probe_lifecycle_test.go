package collect

import (
	"context"
	"crypto"
	"crypto/mlkem"
	"fmt"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// Check that the real runner can provision synthetic credentials, collect
// verified results and reset afterward on each modeled firmware generation.
func TestLifecycleProfiles(t *testing.T) {
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			const serial = 12345678
			card := fakeyk.NewTest(t, fw, serial)
			backend := fakeyk.NewBackend(card)
			readers, err := backend.Readers()
			if err != nil {
				t.Fatal(err)
			}
			r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: fw.String(), FIPS: fw.FIPS()})
			o := Options{ConfirmReset: serial, Interactive: true}
			for _, p := range lifecycleProbes() {
				if p.ID == "F.touch_cached" {
					continue
				} // exercised separately with the card's virtual clock
				o.Only = append(o.Only, p.ID)
			}
			if err := Run(context.Background(), backend, r, o); err != nil {
				t.Fatal(err)
			}
			for _, id := range o.Only {
				switch got := r.Probes[id]; got.Status {
				case "ok", "unsupported", "unmodeled", "skipped":
				default:
					t.Errorf("%s: %s: %s", id, got.Status, got.Detail)
				}
			}
			// These paths are modeled even on the oldest profile (attestation
			// provides policy information there in place of GET METADATA).
			for _, id := range []string{"C.pin_puk_recovery", "E.default_slot_policies", "E.attest_generated", "E.slot_certificate", "E.sign_p256", "E.sign_p384", "F.pin_always", "F.touch_always"} {
				if result := r.Probes[id]; result.Status != "ok" {
					t.Errorf("%s: %s (%s)", id, result.Status, result.Detail)
				}
			}
			if r.Cleanup != "factory_reset" || card.Touches() != 2 {
				t.Errorf("cleanup=%s touches=%d", r.Cleanup, card.Touches())
			}
			if fw == fakeyk.Firmware574FIPS && r.Probes["C.fips_factory_credentials"].Facts["all_changed_generation_and_signature_verified"] != true {
				t.Error("FIPS gate did not reach usable state")
			}
			if fw == fakeyk.Firmware600Beta && r.Probes["E.sign_mldsa87"].Facts["signatures_verified"] != 2 {
				t.Error("missing verified ML-DSA-87 signatures")
			}
		})
	}
}

func TestTouchWorkflowWithoutLiveCues(t *testing.T) {
	const serial = 12345678
	card := fakeyk.NewTest(t, fakeyk.Firmware571, serial)
	backend := fakeyk.NewBackend(card)
	readers, _ := backend.Readers()
	r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: "5.7.1"})
	o := Options{Only: []string{"F.touch_always", "F.touch_cached"}, Interactive: true, ConfirmReset: serial, Transcript: true}
	if err := Run(t.Context(), backend, r, o); err != nil {
		t.Fatal(err)
	}
	for _, id := range o.Only {
		p := r.Probes[id]
		if p.Status != "ok" {
			t.Fatalf("%s: %s: %s", id, p.Status, p.Detail)
		}
		if err := CheckTouchEvidence(id, p); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	if card.Touches() != 4 || r.Cleanup != "factory_reset" {
		t.Fatalf("touches=%d cleanup=%s", card.Touches(), r.Cleanup)
	}
}

// The beta fakeyk profile does not model ML-KEM. Exercise the collector's
// positive path with a standard-library software peer behind the real guard.
// Delegate all other exchanges, including provisioning and reset, to fakeyk.
type lifeKEMTestBackend struct {
	smartcard.Backend
	alg byte
	key crypto.Decapsulator
}

func (b lifeKEMTestBackend) Connect(r string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := b.Backend.Connect(r, mode)
	if err != nil {
		return nil, err
	}
	return lifeKEMTestConn{c, b}, nil
}

type lifeKEMTestConn struct {
	smartcard.Conn
	backend lifeKEMTestBackend
}

func (c lifeKEMTestConn) Transmit(cmd []byte) ([]byte, error) {
	p, ok := decodeDeviceCommand(cmd)
	if !ok || p.p2 != pivtest.SlotKeyManagement {
		return c.Conn.Transmit(cmd)
	}
	var data []byte
	switch p.ins {
	case pivtest.InsGenerate:
		data = pivtest.EncodeTLV(0x7f49, pivtest.EncodeTLV(0x88, c.backend.key.Encapsulator().Bytes()))
	case pivtest.InsAuthenticate:
		if p.p1 != c.backend.alg || p.cla != 0 || cmd[4] != 0 {
			return nil, fmt.Errorf("unexpected ML-KEM request header %x", cmd[:5])
		}
		ct, err := lifeField(p.data, 0x7c, 0x86)
		if err != nil {
			return nil, err
		}
		secret, err := c.backend.key.Decapsulate(ct)
		if err != nil {
			return nil, err
		}
		data = pivtest.EncodeTLV(0x7c, pivtest.EncodeTLV(0x82, secret))
	default:
		return c.Conn.Transmit(cmd)
	}
	return append(data, 0x90, 0), nil
}

func TestLifecycleMLKEMInterop(t *testing.T) {
	for _, tc := range []struct {
		id   string
		alg  byte
		size int
	}{{"E.mlkem768", 0xe6, mlkem.CiphertextSize768}, {"E.mlkem1024", 0xe7, mlkem.CiphertextSize1024}} {
		t.Run(tc.id, func(t *testing.T) {
			var key crypto.Decapsulator
			var err error
			if tc.alg == 0xe6 {
				key, err = mlkem.GenerateKey768()
			} else {
				key, err = mlkem.GenerateKey1024()
			}
			if err != nil {
				t.Fatal(err)
			}
			const serial = 12345678
			// The wrapped transport must identify itself through normal guard
			// checks. The 4.x fake models standalone PIV identification fully;
			// only the two crypto exchanges come from this synthetic peer.
			b := lifeKEMTestBackend{fakeyk.NewBackend(fakeyk.NewTest(t, fakeyk.Firmware437, serial)), tc.alg, key}
			readers, err := b.Readers()
			if err != nil {
				t.Fatal(err)
			}
			r := NewReport("fake", DeviceInfo{Reader: readers[0], Serial: serial, Firmware: "software ML-KEM peer"})
			if err := Run(context.Background(), b, r, Options{ConfirmReset: serial, Only: []string{tc.id}}); err != nil {
				t.Fatal(err)
			}
			p := r.Probes[tc.id]
			if p.Status != "ok" || p.Facts["decapsulation_verified"] != true || p.Facts["shared_secret_bytes"] != mlkem.SharedKeySize || p.Facts["ciphertext_bytes"] != tc.size {
				t.Fatalf("%s: %s; facts=%v", p.Status, p.Detail, p.Facts)
			}
		})
	}
}
