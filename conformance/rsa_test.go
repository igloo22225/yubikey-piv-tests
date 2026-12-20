package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// rsaSizes are the PIV RSA key algorithms, all of which 5.7.4 hardware
// generates and signs with, all but RSA-1024 on 5.7.4 FIPS, and only RSA-1024
// and RSA-2048 on 5.2.4 and 5.4.
var rsaSizes = []struct {
	name string
	alg  byte
	bits int
	// refusedBy is the firmware whose GENERATE refuses the size with SW 6A80
	// (E.sign_rsa*).
	refusedBy []*fakeyk.Firmware
}{
	{"RSA1024", pivtest.AlgRSA1024, 1024, []*fakeyk.Firmware{fakeyk.Firmware574FIPS}},
	{"RSA2048", pivtest.AlgRSA2048, 2048, nil},
	{"RSA3072", pivtest.AlgRSA3072, 3072, rsaRefusedAbove2048},
	{"RSA4096", pivtest.AlgRSA4096, 4096, rsaRefusedAbove2048},
}

// rsaRefusedAbove2048 is the firmware that refuses RSA keys larger than 2048
// bits.
var rsaRefusedAbove2048 = []*fakeyk.Firmware{fakeyk.Firmware524, fakeyk.Firmware542FIPS, fakeyk.Firmware543FIPS}

// rsaSHA256DigestInfo is the DER DigestInfo prefix of a SHA-256 digest
// (RFC 8017, Section 9.2, Note 1).
var rsaSHA256DigestInfo = []byte{
	0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
	0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
}

// rsaPKCS1v15Block returns the size-byte PKCS #1 v1.5 signature block
// 00 01 FF…FF 00 DigestInfo for a SHA-256 digest, which the raw RSA private
// key operation turns into a signature.
func rsaPKCS1v15Block(size int, digest [sha256.Size]byte) []byte {
	t := slices.Concat(rsaSHA256DigestInfo, digest[:])
	block := make([]byte, size)
	block[1] = 0x01
	for i := 2; i < size-len(t)-1; i++ {
		block[i] = 0xff
	}
	copy(block[size-len(t):], t)
	return block
}

// rsaTarget returns a connection to a new fake card of fw with the test
// credentials set, as 5.7.4 FIPS firmware requires for GENERATE.
func rsaTarget(t *testing.T, fw *fakeyk.Firmware) *pivtest.Conn {
	t.Helper()
	yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
	setCredentials(t, yk)
	return yk
}

// rsaGenerate generates a bits-sized RSA key in slot with the given policies,
// authenticating with testKey, and checks the public key that GENERATE
// returns. Hardware was measured generating and signing with RSA keys, not
// reporting their metadata, which fails closed (TestRSAUnmodeled).
func rsaGenerate(t *testing.T, yk *pivtest.Conn, slot, alg byte, bits int, pinPolicy, touchPolicy byte) *rsa.PublicKey {
	t.Helper()
	key, err := yk.GenerateKey(testKey, slot, alg, pinPolicy, touchPolicy)
	if err != nil {
		t.Fatalf("GenerateKey(%02x, RSA-%d): %v", slot, bits, err)
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("GenerateKey(%02x, RSA-%d) = %T, want *rsa.PublicKey", slot, bits, key)
	}
	if pub.N.BitLen() != bits || pub.E != 65537 {
		t.Errorf("GenerateKey(%02x, RSA-%d) = %d-bit modulus with exponent %d, want %d bits with exponent 65537", slot, bits, pub.N.BitLen(), pub.E, bits)
	}
	return pub
}

// rsaSign signs the SHA-256 digest of msg with the raw RSA private key
// operation of the key in slot, and verifies the PKCS #1 v1.5 signature with
// pub.
func rsaSign(yk *pivtest.Conn, slot, alg byte, pub *rsa.PublicKey, msg string) error {
	digest := sha256.Sum256([]byte(msg))
	sig, err := yk.RawRSAAuth(slot, alg, rsaPKCS1v15Block(pub.Size(), digest))
	if err != nil {
		return err
	}
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("RSA-%d signature (%d bytes) does not verify: %w", pub.N.BitLen(), len(sig), err)
	}
	return nil
}

// rsaSignAndVerify reports an error unless rsaSign succeeds.
func rsaSignAndVerify(t *testing.T, yk *pivtest.Conn, slot, alg byte, pub *rsa.PublicKey, msg string) {
	t.Helper()
	if err := rsaSign(yk, slot, alg, pub, msg); err != nil {
		t.Errorf("RSA signature of %q in slot %02x: %v", msg, slot, err)
	}
}

// TestRSAGenerateAndSign generates every RSA key size on every measured
// firmware and verifies PKCS #1 v1.5 signatures made with the raw RSA private
// key operation, or checks that the firmware refuses the size with SW 6A80.
// From RSA-2048 up, the GENERAL AUTHENTICATE data (266, 394, and 522 bytes)
// needs command chaining, and the response needs GET RESPONSE.
func TestRSAGenerateAndSign(t *testing.T) {
	for _, fw := range measuredFirmwares {
		for _, tt := range rsaSizes {
			t.Run(fw.String()+"/"+tt.name, func(t *testing.T) {
				yk := rsaTarget(t, fw)
				slot := pivtest.SlotAuthentication
				if slices.Contains(tt.refusedBy, fw) {
					_, err := yk.GenerateKey(testKey, slot, tt.alg, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
					if !errors.Is(err, pivtest.SWError(pivtest.SWIncorrectData)) {
						t.Errorf("GenerateKey(%02x, RSA-%d) = %v, want SW 6A80", slot, tt.bits, err)
					}
					return
				}
				pub := rsaGenerate(t, yk, slot, tt.alg, tt.bits, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
				if err := yk.VerifyPIN(testPIN); err != nil {
					t.Fatal(err)
				}
				rsaSignAndVerify(t, yk, slot, tt.alg, pub, "first")
				rsaSignAndVerify(t, yk, slot, tt.alg, pub, "second")
			})
		}
	}
}

// TestRSAPINAlwaysChained checks that a PIN-always RSA-2048 key signs after
// VERIFY even though its chained GENERAL AUTHENTICATE puts a first fragment
// between VERIFY and the final fragment, as measured on 5.7.4 and 5.7.4 FIPS.
func TestRSAPINAlwaysChained(t *testing.T) {
	for _, fw := range measured574 {
		t.Run(fw.String(), func(t *testing.T) {
			yk := rsaTarget(t, fw)
			slot := pivtest.SlotSignature
			pub := rsaGenerate(t, yk, slot, pivtest.AlgRSA2048, 2048, pivtest.PINPolicyAlways, pivtest.TouchPolicyNever)
			for _, msg := range []string{"first", "second"} {
				if err := yk.VerifyPIN(testPIN); err != nil {
					t.Fatal(err)
				}
				rsaSignAndVerify(t, yk, slot, pivtest.AlgRSA2048, pub, msg)
			}
		})
	}
}

// TestRSAUnmodeled checks that RSA behavior real hardware was not measured
// doing fails closed with fakeyk.ErrNotModeled.
func TestRSAUnmodeled(t *testing.T) {
	t.Run("GenerateWithoutMeasurements", func(t *testing.T) {
		yk := fakeTarget(t, fakeyk.Firmware571, 12345678, fakeyk.PCSCProfileMacOS).open(t)
		_, err := yk.GenerateKey(pivtest.DefaultMgmtKey, pivtest.SlotAuthentication, pivtest.AlgRSA2048, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("GenerateKey(RSA-2048) on %v = %v, want ErrNotModeled", fakeyk.Firmware571, err)
		}
	})

	// The smallest RSA key each measured firmware generates.
	for _, fw := range measuredFirmwares {
		alg, bits := pivtest.AlgRSA1024, 1024
		if fw == fakeyk.Firmware574FIPS {
			alg, bits = pivtest.AlgRSA2048, 2048
		}
		t.Run(fw.String(), func(t *testing.T) {
			tg := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS)
			yk := tg.open(t)
			setCredentials(t, yk)
			slot := pivtest.SlotAuthentication
			pub := rsaGenerate(t, yk, slot, alg, bits, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}

			if _, err := yk.Attest(slot); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("Attest(%02x) of an RSA key = %v, want ErrNotModeled", slot, err)
			}
			// Firmware before 5.3 has no GET METADATA.
			if _, err := yk.KeyMetadata(slot); tg.atLeast(5, 3) && !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("KeyMetadata(%02x) of an RSA key = %v, want ErrNotModeled", slot, err)
			}

			block := rsaPKCS1v15Block(pub.Size(), sha256.Sum256([]byte("unmodeled")))
			for _, in := range []struct {
				name  string
				input []byte
			}{
				{"an empty input", nil},
				{"a block one byte short", block[1:]},
				{"a block with an extra leading zero", append([]byte{0x00}, block...)},
				{"an input above the modulus", bytes.Repeat([]byte{0xff}, pub.Size())},
			} {
				if _, err := yk.RawRSAAuth(slot, alg, in.input); !errors.Is(err, fakeyk.ErrNotModeled) {
					t.Errorf("RawRSAAuth(%02x) of %s (%d bytes) = %v, want ErrNotModeled", slot, in.name, len(in.input), err)
				}
			}

			rsaSignAndVerify(t, yk, slot, alg, pub, "after unmodeled operations")
		})
	}
}
