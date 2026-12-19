package conformance_test

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// objectStorageSize returns the card storage consumed by a data object with an
// n-byte value: 7 bytes of on-card overhead plus the 53 TLV that GET DATA
// returns.
func objectStorageSize(n int) int {
	switch {
	case n < 0x80:
		return 7 + 2 + n
	case n <= 0xff:
		return 7 + 3 + n
	default:
		return 7 + 4 + n
	}
}

// patternedValue returns n bytes that differ for each seed and along the
// value, so readbacks catch swapped, shifted, or truncated objects. Mixing in
// the high index byte keeps the pattern from repeating every 256 bytes, so
// swapped or duplicated response chunks do not match.
func patternedValue(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i) ^ byte(i>>8) ^ seed
	}
	return b
}

// wantStoredObject checks that object id reads back as want, or is absent if
// want is nil.
func wantStoredObject(t *testing.T, yk *pivtest.Conn, when string, id uint32, want []byte) {
	t.Helper()
	got, err := yk.GetObject(id)
	if want == nil {
		if !errors.Is(err, pivtest.ErrNotFound) {
			t.Errorf("%s, GetObject(%06x) = %d bytes, %v, want ErrNotFound", when, id, len(got), err)
		}
		return
	}
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s, GetObject(%06x) = %d bytes, %v, want the %d bytes written", when, id, len(got), err, len(want))
	}
}

func TestDiscoveryObject(t *testing.T) {
	want := []byte{
		0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10,
		0x00, 0x01, 0x00, 0x5f, 0x2f, 0x02, 0x40, 0x00,
	}
	wantTLVs := []pivtest.TLV{
		// Full PIV application AID.
		{Tag: 0x4f, Value: []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}},
		// PIN usage policy: PIV application PIN only, no global PIN.
		{Tag: 0x5f2f, Value: []byte{0x40, 0x00}},
	}
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).connect(t)
			resp, sw, err := yk.Transmit([]byte{0x00, pivtest.InsGetData, 0x3f, 0xff, 0x03, 0x5c, 0x01, 0x7e})
			if err != nil || sw != pivtest.SWOK {
				t.Fatalf("GET DATA 7E = %x, %04x, %v, want SW 9000", resp, sw, err)
			}
			if !bytes.Equal(resp, want) {
				t.Errorf("GET DATA 7E = %x, want %x", resp, want)
			}
			outer, err := pivtest.ParseTLVs(resp)
			if err != nil || len(outer) != 1 || outer[0].Tag != 0x7e {
				t.Fatalf("GET DATA 7E = %x (%v), want a single 7E TLV", resp, err)
			}
			inner, err := pivtest.ParseTLVs(outer[0].Value)
			if err != nil || !slices.EqualFunc(inner, wantTLVs, func(a, b pivtest.TLV) bool {
				return a.Tag == b.Tag && bytes.Equal(a.Value, b.Value)
			}) {
				t.Errorf("Discovery Object TLVs = %x, %v, want %x", inner, err, wantTLVs)
			}
		})
	}
}

func TestMetadataAttestationAndUnmodeled(t *testing.T) {
	type profile struct {
		name string
		fw   *fakeyk.Firmware
	}
	var profiles []profile
	for _, fw := range fakeyk.Firmwares() {
		profiles = append(profiles, profile{fw.String(), fw})
	}
	profiles = append(profiles, profile{fakeyk.Firmware437NotSupported.String() + " FunctionNotSupported", fakeyk.Firmware437NotSupported})
	for _, p := range profiles {
		t.Run(p.name, func(t *testing.T) {
			tg := fakeTarget(t, p.fw, 12345678, fakeyk.PCSCProfileMacOS)
			yk := tg.connect(t)
			getMetadata := func(ref byte) ([]byte, uint16, error) {
				return yk.Transmit([]byte{0x00, pivtest.InsGetMetadata, 0x00, ref})
			}

			var unsupported uint16
			switch {
			case p.fw == fakeyk.Firmware437NotSupported:
				unsupported = pivtest.SWFunctionNotSupported
			case !tg.atLeast(5, 3):
				unsupported = pivtest.SWInsNotSupported
			}
			if unsupported != 0 {
				for _, ref := range []byte{0xf9, 0x99} {
					if resp, sw, err := getMetadata(ref); err != nil || sw != unsupported {
						t.Errorf("GET METADATA %02x = %x, %04x, %v, want SW %04x", ref, resp, sw, err, unsupported)
					}
				}
				return
			}

			cert, _ := readDeviceAttestCert(t, yk)
			pub, ok := cert.PublicKey.(*rsa.PublicKey)
			if !ok {
				t.Fatalf("attestation certificate key is %T, want *rsa.PublicKey", cert.PublicKey)
			}

			resp, sw, err := getMetadata(0xf9)
			if err != nil || sw != pivtest.SWOK {
				t.Fatalf("GET METADATA f9 = %x, %04x, %v, want SW 9000", resp, sw, err)
			}
			tlvs, err := pivtest.ParseTLVs(resp)
			if err != nil {
				t.Fatalf("GET METADATA f9 = %x: %v", resp, err)
			}
			meta := make(map[uint][]byte, len(tlvs))
			for _, tlv := range tlvs {
				meta[tlv.Tag] = tlv.Value
			}
			for _, tt := range []struct {
				tag  uint
				what string
				want []byte
			}{
				{0x01, "algorithm (RSA-2048)", []byte{0x07}},
				{0x02, "PIN and touch policy", []byte{pivtest.PINPolicyOnce, pivtest.TouchPolicyNever}},
				{0x03, "origin (imported)", []byte{0x02}},
			} {
				if got := meta[tt.tag]; !bytes.Equal(got, tt.want) {
					t.Errorf("GET METADATA f9 %s (tag %02x) = %x, want %x", tt.what, tt.tag, got, tt.want)
				}
			}
			key, err := pivtest.ParseTLVs(meta[0x04])
			if err != nil || len(key) != 2 || key[0].Tag != 0x81 || key[1].Tag != 0x82 {
				t.Fatalf("GET METADATA f9 public key (tag 04) = %x (%v), want modulus (81) and exponent (82)", meta[0x04], err)
			}
			if !bytes.Equal(key[0].Value, pub.N.Bytes()) {
				t.Errorf("GET METADATA f9 modulus = %x, want attestation certificate modulus %x", key[0].Value, pub.N.Bytes())
			}
			if e := big.NewInt(int64(pub.E)).Bytes(); !bytes.Equal(key[1].Value, e) {
				t.Errorf("GET METADATA f9 exponent = %x, want attestation certificate exponent %x", key[1].Value, e)
			}

			// 0x99 is a key reference outside the modeled retired-key slots
			// (0x82-0x95). Real hardware's answer for it is unprobed, so the fake
			// must refuse rather than guess.
			if resp, sw, err := getMetadata(0x99); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("GET METADATA 99 = %x, %04x, %v, want ErrNotModeled", resp, sw, err)
			}
		})
	}
}

func TestPutDataSizeCeiling(t *testing.T) {
	// PUT DATA wraps the value in 5C 03 <id> 53 82 <len>, 9 bytes in total, so
	// 3063 bytes is the largest value within the 3072-byte command limit.
	const fits, tooLong, swWrongLength = 0x5fa001, 0x5fa002, 0x6700
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			value := patternedValue(0x01, 3063)
			if err := yk.PutObject(pivtest.DefaultMgmtKey, fits, value); err != nil {
				t.Fatalf("PutObject(%06x) with 3063 bytes: %v", fits, err)
			}
			wantStoredObject(t, yk, "after a 3072-byte PUT DATA", fits, value)
			if err := yk.PutObject(pivtest.DefaultMgmtKey, tooLong, patternedValue(0x02, 3064)); !errors.Is(err, pivtest.SWError(swWrongLength)) {
				t.Errorf("PutObject(%06x) with 3064 bytes = %v, want SW 6700", tooLong, err)
			}
			wantStoredObject(t, yk, "after a 3073-byte PUT DATA", tooLong, nil)
			wantStoredObject(t, yk, "after a 3073-byte PUT DATA", fits, value)
		})
	}
}

func TestStorageExhaustion(t *testing.T) {
	// All objects stay below the 2805-byte YubiKey 4 threshold beyond which
	// modifying or deleting an older object crashes the card (fakeyk.ErrCrashed),
	// and only the most recently written object is ever deleted.
	const capacity, fillSize, swNotEnoughMemory = 51193, 2000, 0x6a84
	key := pivtest.DefaultMgmtKey
	for _, fw := range fakeyk.Firmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			_, attestation := readDeviceAttestCert(t, yk)
			remaining := capacity - objectStorageSize(len(attestation))

			// Fill while another object still leaves room for a 1-byte one, so
			// the exact-fit object below is never empty.
			var fills []uint32
			for id := uint32(0x5fa100); remaining >= objectStorageSize(fillSize)+objectStorageSize(1); id++ {
				if err := yk.PutObject(key, id, patternedValue(byte(len(fills)), fillSize)); err != nil {
					t.Fatalf("PutObject(%06x) with %d bytes free: %v", id, remaining, err)
				}
				fills = append(fills, id)
				remaining -= objectStorageSize(fillSize)
			}
			exactFit := remaining - objectStorageSize(0)
			for objectStorageSize(exactFit) > remaining {
				exactFit--
			}
			last := 0x5fa100 + uint32(len(fills))
			spare := last + 1

			if err := yk.PutObject(key, last, patternedValue(0xe0, exactFit+1)); !errors.Is(err, pivtest.SWError(swNotEnoughMemory)) {
				t.Errorf("PutObject(%06x) with %d bytes and %d bytes free = %v, want SW 6A84", last, exactFit+1, remaining, err)
			}
			wantStoredObject(t, yk, "after an oversized PUT DATA", last, nil)

			full := patternedValue(0xe1, exactFit)
			if err := yk.PutObject(key, last, full); err != nil {
				t.Fatalf("PutObject(%06x) with %d bytes and %d bytes free: %v", last, exactFit, remaining, err)
			}
			wantStoredObject(t, yk, "after filling storage", last, full)
			if err := yk.PutObject(key, spare, []byte{0x01}); !errors.Is(err, pivtest.SWError(swNotEnoughMemory)) {
				t.Errorf("with storage full, PutObject(%06x) with 1 byte = %v, want SW 6A84", spare, err)
			}
			wantStoredObject(t, yk, "with storage full", spare, nil)

			if err := yk.DeleteObject(key, last); err != nil {
				t.Fatalf("DeleteObject(%06x): %v", last, err)
			}
			wantStoredObject(t, yk, "after DeleteObject", last, nil)
			again := patternedValue(0xe2, exactFit)
			if err := yk.PutObject(key, spare, again); err != nil {
				t.Fatalf("after DeleteObject(%06x), PutObject(%06x) with %d bytes: %v", last, spare, exactFit, err)
			}
			wantStoredObject(t, yk, "after reclaiming storage", spare, again)
			for i, id := range fills {
				wantStoredObject(t, yk, "after reclaiming storage", id, patternedValue(byte(i), fillSize))
			}
		})
	}
}
