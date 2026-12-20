package conformance_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// TestImportP256Key checks IMPORT ASYMMETRIC KEY of a host-generated P-256 key
// with the measured template (06 scalar, AA PIN policy, AB touch policy) on
// every measured firmware, with the credentials changed as in the hardware
// probe E.import_p256, and that unmeasured imports fail closed without
// touching the slot: on legacy firmware, with unmeasured templates, and on
// 5.7.4 FIPS with the factory credentials.
func TestImportP256Key(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, fw := range measuredFirmwares {
		t.Run(fw.String(), func(t *testing.T) {
			tg := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS)
			testImportP256Key(t, tg, openWithTestCredentials(t, tg), priv, scalar)
		})
	}

	for _, tc := range []struct {
		name string
		fw   *fakeyk.Firmware
	}{
		{"FIPSFactoryCredentials", fakeyk.Firmware574FIPS},
		{"UnmodeledFirmware", fakeyk.Firmware571},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yk := fakeTarget(t, tc.fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			err := yk.ImportECKey(pivtest.DefaultMgmtKey, 0x82, pivtest.AlgECCP256, scalar, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
			if !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("ImportECKey(82) on firmware %v: %v, want ErrNotModeled", tc.fw, err)
			}
			if _, err := yk.KeyMetadata(0x82); !errors.Is(err, pivtest.ErrNotFound) {
				t.Errorf("KeyMetadata(82) after an unmodeled import: %v, want ErrNotFound", err)
			}
		})
	}
}

// testImportP256Key imports priv, whose private scalar is scalar, over yk,
// a connection to tg with the test credentials set and nothing authenticated.
func testImportP256Key(t *testing.T, tg target, yk *pivtest.Conn, priv *ecdsa.PrivateKey, scalar []byte) {
	// wantEmpty checks that slot holds no key with GET METADATA, or with
	// ATTEST on firmware before 5.3, which has no GET METADATA.
	wantEmpty := func(slot byte, when string) {
		t.Helper()
		if tg.atLeast(5, 3) {
			if _, err := yk.KeyMetadata(slot); !errors.Is(err, pivtest.ErrNotFound) {
				t.Errorf("KeyMetadata(%02x) %s: %v, want ErrNotFound", slot, when, err)
			}
		} else if _, err := yk.Attest(slot); !errors.Is(err, pivtest.ErrNotFound) {
			t.Errorf("Attest(%02x) %s: %v, want ErrNotFound", slot, when, err)
		}
	}

	err := yk.ImportECKey(nil, 0x82, pivtest.AlgECCP256, scalar, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if !errors.Is(err, pivtest.SWError(pivtest.SWSecurityStatus)) {
		t.Fatalf("ImportECKey(82) without the management key: %v, want SW 6982", err)
	}
	wantEmpty(0x82, "after a refused import")

	err = yk.ImportECKey(testKey, 0x82, pivtest.AlgECCP256, scalar, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		t.Fatalf("ImportECKey(82): %v", err)
	}
	if tg.atLeast(5, 3) {
		meta, err := yk.KeyMetadata(0x82)
		if err != nil {
			t.Fatalf("KeyMetadata(82): %v", err)
		}
		if meta.Alg != pivtest.AlgECCP256 || meta.Origin != pivtest.OriginImported ||
			meta.PINPolicy != pivtest.PINPolicyOnce || meta.TouchPolicy != pivtest.TouchPolicyNever || !priv.PublicKey.Equal(meta.Pub) {
			t.Errorf("KeyMetadata(82) = alg %#02x, origin %#02x, policies %#02x/%#02x, imported key %v; want alg %#02x, origin %#02x, policies %#02x/%#02x, imported key true",
				meta.Alg, meta.Origin, meta.PINPolicy, meta.TouchPolicy, priv.PublicKey.Equal(meta.Pub),
				pivtest.AlgECCP256, pivtest.OriginImported, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		}
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("imported"))
	if _, err := yk.Sign(0x82, pivtest.AlgECCP256, &priv.PublicKey, digest[:], ""); err != nil {
		t.Errorf("Sign(82) with the imported key: %v", err)
	}
	if _, err := yk.Attest(0x82); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("Attest(82) of an imported key: %v, want ErrNotModeled", err)
	}

	// Hardware was only measured importing a valid P-256 scalar with both
	// policies into a key slot.
	order := elliptic.P256().Params().N.FillBytes(make([]byte, 32))
	for _, tc := range []struct {
		name                   string
		slot, alg              byte
		scalar                 []byte
		pinPolicy, touchPolicy byte
	}{
		{"a P-384 key", 0x83, pivtest.AlgECCP384, randomBytes(48), pivtest.PINPolicyOnce, pivtest.TouchPolicyNever},
		{"no policies", 0x83, pivtest.AlgECCP256, scalar, 0, 0},
		{"only a PIN policy", 0x83, pivtest.AlgECCP256, scalar, pivtest.PINPolicyOnce, 0},
		{"only a touch policy", 0x83, pivtest.AlgECCP256, scalar, 0, pivtest.TouchPolicyNever},
		{"an invalid PIN policy", 0x83, pivtest.AlgECCP256, scalar, 0x04, pivtest.TouchPolicyNever},
		{"a 31-byte scalar", 0x83, pivtest.AlgECCP256, scalar[1:], pivtest.PINPolicyOnce, pivtest.TouchPolicyNever},
		{"a zero scalar", 0x83, pivtest.AlgECCP256, make([]byte, 32), pivtest.PINPolicyOnce, pivtest.TouchPolicyNever},
		{"the curve order as the scalar", 0x83, pivtest.AlgECCP256, order, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever},
		{"a non-key reference", 0x99, pivtest.AlgECCP256, scalar, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever},
	} {
		err := yk.ImportECKey(testKey, tc.slot, tc.alg, tc.scalar, tc.pinPolicy, tc.touchPolicy)
		if !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("ImportECKey(%02x) with %s: %v, want ErrNotModeled", tc.slot, tc.name, err)
		}
	}
	data := slices.Concat(
		pivtest.EncodeTLV(0x06, scalar),
		pivtest.EncodeTLV(0xaa, []byte{pivtest.PINPolicyOnce}),
		pivtest.EncodeTLV(0xab, []byte{pivtest.TouchPolicyNever}),
		pivtest.EncodeTLV(0x07, nil),
	)
	cmd := shortAPDU(pivtest.InsImportKey, pivtest.AlgECCP256, 0x83, data)
	if _, sw, err := yk.Transmit(cmd); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("IMPORT ASYMMETRIC KEY with an unknown tag = %04x, %v, want ErrNotModeled", sw, err)
	}
	wantEmpty(0x83, "after unmodeled imports")
}

// TestMoveAndDeleteKey checks MOVE KEY (P1 destination, P2 source) and DELETE
// KEY (P1 FF) on 5.7.4 and 5.7.4 FIPS, with the credentials changed as in the
// hardware probe E.move_delete, that 5.2.4 and 5.4 answer them with SW 6D00,
// and that unmeasured moves fail closed without touching either slot: on
// legacy firmware, and on 5.7.4 FIPS after the factory management key is
// restored. Hardware was measured signing with and deleting a moved key, but
// not reporting its metadata or attesting it, which fail closed.
func TestMoveAndDeleteKey(t *testing.T) {
	for _, fw := range measured574 {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			setCredentials(t, yk)
			testMoveAndDeleteKey(t, yk)
		})
	}

	// Hardware sent only MOVE KEY; fakeyk answers DELETE KEY, the same
	// instruction, alike.
	for _, fw := range []*fakeyk.Firmware{fakeyk.Firmware524, fakeyk.Firmware542FIPS, fakeyk.Firmware543FIPS} {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			setCredentials(t, yk)
			pub, err := yk.GenerateKey(testKey, 0x82, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
			if err != nil {
				t.Fatal(err)
			}
			unsupported := pivtest.SWError(pivtest.SWInsNotSupported)
			if err := yk.MoveKey(nil, 0x83, 0x82); !errors.Is(err, unsupported) {
				t.Errorf("MoveKey(83, 82): %v, want SW 6D00", err)
			}
			if err := yk.DeleteKey(nil, 0x82); !errors.Is(err, unsupported) {
				t.Errorf("DeleteKey(82): %v, want SW 6D00", err)
			}
			if err := yk.VerifyPIN(testPIN); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("kept"))
			if _, err := yk.Sign(0x82, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
				t.Errorf("Sign(82) after refused MOVE and DELETE: %v", err)
			}
		})
	}

	t.Run("UnmodeledFirmware", func(t *testing.T) {
		unmodeled := fakeTarget(t, fakeyk.Firmware571, 12345678, fakeyk.PCSCProfileMacOS).open(t)
		if _, err := unmodeled.GenerateKey(pivtest.DefaultMgmtKey, 0x82, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever); err != nil {
			t.Fatal(err)
		}
		if err := unmodeled.MoveKey(nil, 0x83, 0x82); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("MoveKey(83, 82) on firmware %v: %v, want ErrNotModeled", fakeyk.Firmware571, err)
		}
		if err := unmodeled.DeleteKey(nil, 0x82); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("DeleteKey(82) on firmware %v: %v, want ErrNotModeled", fakeyk.Firmware571, err)
		}
		if _, err := unmodeled.KeyMetadata(0x82); err != nil {
			t.Errorf("KeyMetadata(82) after unmodeled MOVE and DELETE on firmware %v: %v, want the generated key", fakeyk.Firmware571, err)
		}
	})

	// Hardware moved and deleted keys only with all three credentials
	// changed; restoring the factory management key reenters the FIPS
	// factory-credential gate.
	t.Run("FIPSFactoryManagementKey", func(t *testing.T) {
		yk := fakeTarget(t, fakeyk.Firmware574FIPS, 12345678, fakeyk.PCSCProfileMacOS).open(t)
		setCredentials(t, yk)
		pub, err := yk.GenerateKey(testKey, 0x82, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
		if err != nil {
			t.Fatal(err)
		}
		if err := yk.SetMgmtKey(testKey, pivtest.DefaultMgmtKey); err != nil {
			t.Fatal(err)
		}
		if err := yk.MoveKey(pivtest.DefaultMgmtKey, 0x83, 0x82); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("MoveKey(83, 82) with the factory management key: %v, want ErrNotModeled", err)
		}
		if err := yk.DeleteKey(pivtest.DefaultMgmtKey, 0x82); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("DeleteKey(82) with the factory management key: %v, want ErrNotModeled", err)
		}
		if _, err := yk.KeyMetadata(0x83); !errors.Is(err, pivtest.ErrNotFound) {
			t.Errorf("KeyMetadata(83) after an unmodeled MOVE: %v, want ErrNotFound", err)
		}
		if err := yk.VerifyPIN(testPIN); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte("kept"))
		if _, err := yk.Sign(0x82, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
			t.Errorf("Sign(82) after unmodeled MOVE and DELETE: %v", err)
		}
	})
}

// testMoveAndDeleteKey moves and deletes keys over yk, which has the test
// credentials set.
func testMoveAndDeleteKey(t *testing.T, yk *pivtest.Conn) {
	pub, err := yk.GenerateKey(testKey, 0x82, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	if err := yk.MoveKey(testKey, 0x83, 0x82); err != nil {
		t.Fatalf("MoveKey(83, 82): %v", err)
	}
	if _, err := yk.KeyMetadata(0x82); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("KeyMetadata(82) after moving its key: %v, want ErrNotFound", err)
	}
	if _, err := yk.KeyMetadata(0x83); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("KeyMetadata(83) of the moved key: %v, want ErrNotModeled", err)
	}
	if _, err := yk.Attest(0x83); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("Attest(83) of the moved key: %v, want ErrNotModeled", err)
	}
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("moved"))
	if _, err := yk.Sign(0x83, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
		t.Errorf("Sign(83) with the moved key: %v", err)
	}

	// Hardware was only measured moving a key into an empty slot and deleting
	// a key, with no certificate stored for either slot.
	other, err := yk.GenerateKey(nil, 0x84, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		dst, src byte
	}{
		{"onto an occupied slot", 0x84, 0x83},
		{"onto the same slot", 0x83, 0x83},
		{"from an empty slot", 0x85, 0x82},
		{"deleting an empty slot", 0xff, 0x82},
		{"to a non-key reference", 0x99, 0x83},
		{"from a non-key reference", 0x85, 0x99},
	} {
		if err := yk.MoveKey(nil, tc.dst, tc.src); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("MoveKey(%02x, %02x) %s: %v, want ErrNotModeled", tc.dst, tc.src, tc.name, err)
		}
	}
	cert := selfSignedCert(t, pub)
	if err := yk.SetCertificate(nil, 0x85, cert); err != nil {
		t.Fatal(err)
	}
	if err := yk.MoveKey(nil, 0x85, 0x83); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("MoveKey(85, 83) onto a slot with a certificate: %v, want ErrNotModeled", err)
	}
	if err := yk.SetCertificate(nil, 0x84, cert); err != nil {
		t.Fatal(err)
	}
	if err := yk.DeleteKey(nil, 0x84); !errors.Is(err, fakeyk.ErrNotModeled) {
		t.Errorf("DeleteKey(84) with a certificate: %v, want ErrNotModeled", err)
	}
	if _, err := yk.Sign(0x83, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
		t.Errorf("Sign(83) after unmodeled moves: %v", err)
	}
	if _, err := yk.Sign(0x84, pivtest.AlgECCP256, other, digest[:], ""); err != nil {
		t.Errorf("Sign(84) after unmodeled moves: %v", err)
	}
	if _, err := yk.KeyMetadata(0x85); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("KeyMetadata(85) after unmodeled moves: %v, want ErrNotFound", err)
	}

	if err := yk.DeleteKey(testKey, 0x83); err != nil {
		t.Fatalf("DeleteKey(83): %v", err)
	}
	if _, err := yk.KeyMetadata(0x83); !errors.Is(err, pivtest.ErrNotFound) {
		t.Errorf("KeyMetadata(83) after deleting its key: %v, want ErrNotFound", err)
	}
}

// TestReplacedKeyNeedsNewTouch checks that a cached touch belongs to the key
// that was touched: a different cached-touch key that takes its slot, by
// deleting and moving or by generating over it, needs a touch of its own
// within the cache period.
func TestReplacedKeyNeedsNewTouch(t *testing.T) {
	const slot = 0x82
	generate := func(t *testing.T, yk *pivtest.Conn, slot byte) crypto.PublicKey {
		t.Helper()
		pub, err := yk.GenerateKey(pivtest.DefaultMgmtKey, slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyCached)
		if err != nil {
			t.Fatalf("GenerateKey(%02x): %v", slot, err)
		}
		return pub
	}
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, yk *pivtest.Conn) crypto.PublicKey
	}{
		{"DeleteThenMoveIn", func(t *testing.T, yk *pivtest.Conn) crypto.PublicKey {
			pub := generate(t, yk, 0x83)
			if err := yk.DeleteKey(nil, slot); err != nil {
				t.Fatalf("DeleteKey(%02x): %v", slot, err)
			}
			if err := yk.MoveKey(nil, slot, 0x83); err != nil {
				t.Fatalf("MoveKey(%02x, 83): %v", slot, err)
			}
			return pub
		}},
		{"RegenerateInPlace", func(t *testing.T, yk *pivtest.Conn) crypto.PublicKey {
			return generate(t, yk, slot)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg := fakeTarget(t, fakeyk.Firmware574, 12345678, fakeyk.PCSCProfileMacOS)
			yk := tg.open(t)
			sign := func(pub crypto.PublicKey, what string, touches int) {
				t.Helper()
				if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256([]byte(what))
				if _, err := yk.Sign(slot, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
					t.Fatalf("Sign(%02x) with %s: %v", slot, what, err)
				}
				if got := tg.touches(); got != touches {
					t.Errorf("after signing with %s: %d touches, want %d", what, got, touches)
				}
			}
			sign(generate(t, yk, slot), "the first key", 1)
			sign(tc.replace(t, yk), "the replacing key", 2)
		})
	}
}
