package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// makeAgreer generates a key of alg in slot and returns a helper that performs
// key agreement with a fresh host key on the same curve and checks that the
// card and the host compute the same shared secret.
func makeAgreer(t *testing.T, yk *pivtest.Conn, slot, alg, pinPolicy, touchPolicy byte) func() error {
	t.Helper()
	pub, err := yk.GenerateKey(testKey, slot, alg, pinPolicy, touchPolicy)
	if err != nil {
		t.Fatal(err)
	}
	cardPub := ecdhPublicKey(t, pub)
	return func() error {
		_, err := ecdhAgree(yk, slot, alg, cardPub)
		return err
	}
}

// ecdhAgree performs key agreement between the key of alg in slot, whose
// public key is cardPub, and a fresh host key on the same curve, checks that
// the card and the host compute the same shared secret, and returns it.
func ecdhAgree(yk *pivtest.Conn, slot, alg byte, cardPub *ecdh.PublicKey) ([]byte, error) {
	peer, err := cardPub.Curve().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	got, err := yk.ECDH(slot, alg, peer.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	want, err := peer.ECDH(cardPub)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, want) {
		return nil, fmt.Errorf("card shared secret %x, want %x", got, want)
	}
	return got, nil
}

// ecdhPublicKey converts a P-256, P-384, or X25519 public key returned by
// GENERATE ASYMMETRIC KEY PAIR to its crypto/ecdh form.
func ecdhPublicKey(t *testing.T, pub crypto.PublicKey) *ecdh.PublicKey {
	t.Helper()
	switch k := pub.(type) {
	case *ecdh.PublicKey:
		return k
	case *ecdsa.PublicKey:
		ek, err := k.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		return ek
	}
	t.Fatalf("unexpected key agreement public key type %T", pub)
	return nil
}

// ecdhTarget returns a connection to a fresh fake YubiKey with fw, with the
// test credentials set.
func ecdhTarget(t *testing.T, fw *fakeyk.Firmware) (target, *pivtest.Conn) {
	t.Helper()
	tg := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS)
	yk := tg.open(t)
	setCredentials(t, yk)
	return tg, yk
}

// TestECDHAgreement checks that key agreement with P-256, P-384, and X25519
// keys generated on every measured firmware yields the shared secret the host
// computes, and that every measured firmware but non-FIPS 5.7.4 refuses to
// generate X25519 keys with SW 6A80 (E.agree_x25519).
func TestECDHAgreement(t *testing.T) {
	for _, fw := range measuredFirmwares {
		for _, tt := range []struct {
			name string
			alg  byte
			// refusedBy is the firmware whose GENERATE refuses the key with
			// SW 6A80.
			refusedBy []*fakeyk.Firmware
		}{
			{"P256", pivtest.AlgECCP256, nil},
			{"P384", pivtest.AlgECCP384, nil},
			{"X25519", pivtest.AlgX25519, []*fakeyk.Firmware{fakeyk.Firmware524, fakeyk.Firmware542FIPS, fakeyk.Firmware543FIPS, fakeyk.Firmware574FIPS}},
		} {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				_, yk := ecdhTarget(t, fw)
				slot := pivtest.SlotKeyManagement
				if slices.Contains(tt.refusedBy, fw) {
					_, err := yk.GenerateKey(testKey, slot, tt.alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
					if !errors.Is(err, pivtest.SWError(pivtest.SWIncorrectData)) {
						t.Errorf("GenerateKey(%02x, %s) = %v, want SW 6A80", slot, tt.name, err)
					}
					return
				}
				agree := makeAgreer(t, yk, slot, tt.alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
				if err := yk.VerifyPIN(testPIN); err != nil {
					t.Fatal(err)
				}
				for i := range 2 {
					if err := agree(); err != nil {
						t.Errorf("key agreement %d: %v", i+1, err)
					}
				}
			})
		}
	}
}

// TestECDHPolicies checks that key agreement on YubiKey 5.7.4 enforces PIN
// and touch policies like signatures: touch is requested before the PIN
// check, and PINPolicyAlways consumes each VERIFY.
func TestECDHPolicies(t *testing.T) {
	denied := pivtest.SWError(pivtest.SWSecurityStatus)

	t.Run("PINPolicyOnce", func(t *testing.T) {
		_, yk := ecdhTarget(t, fakeyk.Firmware574)
		agree := makeAgreer(t, yk, pivtest.SlotKeyManagement, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if err := agree(); !errors.Is(err, denied) {
			t.Errorf("key agreement without PIN: %v, want SW 6982", err)
		}
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			if err := agree(); err != nil {
				t.Errorf("key agreement %d after PIN: %v", i+1, err)
			}
		}
	})

	t.Run("PINPolicyAlways", func(t *testing.T) {
		_, yk := ecdhTarget(t, fakeyk.Firmware574)
		agree := makeAgreer(t, yk, pivtest.SlotKeyManagement, pivtest.AlgECCP256, pivtest.PINPolicyAlways, pivtest.TouchPolicyNever)
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		if err := agree(); err != nil {
			t.Errorf("key agreement right after PIN: %v", err)
		}
		if err := agree(); !errors.Is(err, denied) {
			t.Errorf("second key agreement without re-verifying PIN: %v, want SW 6982", err)
		}
		if !verified(t, yk) {
			t.Error("after PINPolicyAlways key agreement, the PIN is not verified")
		}
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		if err := agree(); err != nil {
			t.Errorf("key agreement after re-verifying PIN: %v", err)
		}
	})

	t.Run("TouchPolicyAlways", func(t *testing.T) {
		tg, yk := ecdhTarget(t, fakeyk.Firmware574)
		agree := makeAgreer(t, yk, pivtest.SlotKeyManagement, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyAlways)
		if err := agree(); !errors.Is(err, denied) {
			t.Errorf("key agreement without PIN: %v, want SW 6982", err)
		}
		if got := tg.touches(); got != 1 {
			t.Errorf("key agreement without PIN took %d touches, want 1", got)
		}
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		tg.setTouch(false)
		if err := agree(); !errors.Is(err, denied) {
			t.Errorf("key agreement without a touch: %v, want SW 6982", err)
		}
		tg.setTouch(true)
		for i := range 2 {
			if err := agree(); err != nil {
				t.Errorf("touched key agreement %d: %v", i+1, err)
			}
		}
		if got := tg.touches(); got != 3 {
			t.Errorf("key agreements took %d touches in total, want 3", got)
		}
	})
}

// TestECDHUnmodeled checks that key agreement fails closed with ErrNotModeled
// where hardware behavior was not measured: invalid peer keys, keys without
// key agreement, and firmware without measured key agreement.
func TestECDHUnmodeled(t *testing.T) {
	t.Run("PeerKeys", func(t *testing.T) {
		_, yk := ecdhTarget(t, fakeyk.Firmware574)
		for _, k := range []struct{ slot, alg byte }{
			{pivtest.SlotAuthentication, pivtest.AlgECCP256},
			{pivtest.SlotKeyManagement, pivtest.AlgX25519},
			{pivtest.SlotSignature, pivtest.AlgEd25519},
		} {
			if _, err := yk.GenerateKey(testKey, k.slot, k.alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
				t.Fatal(err)
			}
		}
		newPeer := func(curve ecdh.Curve) []byte {
			k, err := curve.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return k.PublicKey().Bytes()
		}
		p256 := newPeer(ecdh.P256())
		offCurve := bytes.Clone(p256)
		offCurve[len(offCurve)-1] ^= 1
		compressed := append([]byte{0x02 | p256[len(p256)-1]&1}, p256[1:33]...)
		x25519 := newPeer(ecdh.X25519())

		// The PIN is not verified: hardware might reject these peer keys
		// before checking the PIN, so they must fail closed rather than
		// answer SW 6982.
		for _, tt := range []struct {
			name      string
			slot, alg byte
			peer      []byte
		}{
			{"P-256 and no peer key", pivtest.SlotAuthentication, pivtest.AlgECCP256, nil},
			{"P-256 and the point at infinity", pivtest.SlotAuthentication, pivtest.AlgECCP256, []byte{0x00}},
			{"P-256 and a peer point without the 04 prefix", pivtest.SlotAuthentication, pivtest.AlgECCP256, p256[1:]},
			{"P-256 and a compressed peer point", pivtest.SlotAuthentication, pivtest.AlgECCP256, compressed},
			{"P-256 and an off-curve peer point", pivtest.SlotAuthentication, pivtest.AlgECCP256, offCurve},
			{"P-256 and a P-384 peer point", pivtest.SlotAuthentication, pivtest.AlgECCP256, newPeer(ecdh.P384())},
			{"X25519 and a 31-byte peer key", pivtest.SlotKeyManagement, pivtest.AlgX25519, x25519[:31]},
			{"X25519 and the all-zero (low-order) peer key", pivtest.SlotKeyManagement, pivtest.AlgX25519, make([]byte, 32)},
			{"an Ed25519 key", pivtest.SlotSignature, pivtest.AlgEd25519, x25519},
		} {
			if _, err := yk.ECDH(tt.slot, tt.alg, tt.peer); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("key agreement with %s: %v, want ErrNotModeled", tt.name, err)
			}
		}
	})

	t.Run("UnmodeledFirmware", func(t *testing.T) {
		_, yk := ecdhTarget(t, fakeyk.Firmware571)
		agree := makeAgreer(t, yk, pivtest.SlotKeyManagement, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		if err := agree(); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("key agreement on firmware %v: %v, want ErrNotModeled", fakeyk.Firmware571, err)
		}
	})
}
