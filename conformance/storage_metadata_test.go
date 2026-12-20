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
	for _, fw := range allFirmwares() {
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

// TestMetadataAttestationAndUnmodeled checks GET METADATA of the attestation
// key (F9) against the device attestation certificate, and of references
// without a key: 00, 96, and 99 report SW 6A88 (reference data not found) on
// firmware that models the measured parameter validation, and fail closed
// elsewhere. References that hardware was not measured on, such as 7F, fail
// closed on every firmware. Firmware before 5.3, such as 5.2.4, answers GET
// METADATA with SW 6D00.
func TestMetadataAttestationAndUnmodeled(t *testing.T) {
	type profile struct {
		name string
		fw   *fakeyk.Firmware
	}
	var profiles []profile
	for _, fw := range allFirmwares() {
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
			measured := measuredFraming(p.fw)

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

			// The firmware ignores P1, as measured on 5.4 and 5.7.4
			// (B.metadata_pin.nonzero_p1).
			cmd := []byte{0x00, pivtest.InsGetMetadata, 0x01, 0xf9}
			if got, sw, err := yk.Transmit(cmd); measured && (err != nil || sw != pivtest.SWOK || !bytes.Equal(got, resp)) {
				t.Errorf("GET METADATA f9 with P1 01 = %x, %04x, %v, want the P1 00 response", got, sw, err)
			} else if !measured && !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("GET METADATA f9 with P1 01 = %x, %04x, %v, want ErrNotModeled", got, sw, err)
			}

			// 0x00, 0x96, and 0x99 hold no key (0x99 is past the retired key
			// slots 0x82-0x95); 0x7f was never measured.
			for _, ref := range []byte{0x00, 0x96, 0x99, 0x7f} {
				resp, sw, err := getMetadata(ref)
				if measured && ref != 0x7f {
					if err != nil || sw != pivtest.SWReferenceDataMissing {
						t.Errorf("GET METADATA %02x = %x, %04x, %v, want SW 6A88", ref, resp, sw, err)
					}
				} else if !errors.Is(err, fakeyk.ErrNotModeled) {
					t.Errorf("GET METADATA %02x = %x, %04x, %v, want ErrNotModeled", ref, resp, sw, err)
				}
			}
		})
	}
}

func TestPutDataSizeCeiling(t *testing.T) {
	// PUT DATA wraps the value in 5C 03 <id> 53 82 <len>, 9 bytes in total, so
	// 3063 bytes is the largest value within the 3072-byte command limit.
	const fits, tooLong, swWrongLength = 0x5fa001, 0x5fa002, 0x6700
	for _, fw := range allFirmwares() {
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
	// All objects stay below the 2805-byte threshold of firmware before 5.4.3
	// (4.3.7, 5.2.4, and 5.4.2 FIPS) beyond which modifying or deleting an
	// older object crashes the card (fakeyk.ErrCrashed), and only the most
	// recently written object is ever modified or deleted.
	const capacity, fillSize, swNotEnoughMemory = 51193, 2000, 0x6a84
	key := pivtest.DefaultMgmtKey
	for _, fw := range allFirmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			// The device attestation object counts with its whole container,
			// including the 71 and FE tags that 5.7.4 FIPS stores after the
			// certificate (G.capacity).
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

			// Real hardware deletes the object that a PUT DATA refused for
			// lack of storage would have overwritten.
			if err := yk.PutObject(key, spare, patternedValue(0xe3, exactFit+1)); !errors.Is(err, pivtest.SWError(swNotEnoughMemory)) {
				t.Errorf("with storage full, overwriting %06x with %d bytes = %v, want SW 6A84", spare, exactFit+1, err)
			}
			wantStoredObject(t, yk, "after a refused overwrite", spare, nil)
			for i, id := range fills {
				wantStoredObject(t, yk, "after a refused overwrite", id, patternedValue(byte(i), fillSize))
			}
		})
	}
}

// TestGetDataNotFound checks that GET DATA of a PIN-protected object without
// the PIN reports SW 6982, and the requests that every measured key answers
// with SW 6A82 (file not found) even without the PIN: invalid P1/P2, which
// are rejected before the PIN check, and 7F61, which is not stored. Firmware
// that does not model the measured parameter validation fails closed on them.
func TestGetDataNotFound(t *testing.T) {
	printedInfo := []byte{0x5c, 0x03, 0x5f, 0xc1, 0x09}
	for _, fw := range allFirmwares() {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).connect(t)
			if resp, sw, err := yk.Transmit(shortAPDU(pivtest.InsGetData, 0x3f, 0xff, printedInfo)); err != nil || sw != pivtest.SWSecurityStatus {
				t.Errorf("GET DATA 5FC109 without PIN = %x, %04x, %v, want SW 6982", resp, sw, err)
			}
			for _, tc := range []struct {
				name   string
				p1, p2 byte
				data   []byte
			}{
				{"5FC109 with P1/P2 0000", 0x00, 0x00, printedInfo},
				{"7F61", 0x3f, 0xff, []byte{0x5c, 0x02, 0x7f, 0x61}},
			} {
				resp, sw, err := yk.Transmit(shortAPDU(pivtest.InsGetData, tc.p1, tc.p2, tc.data))
				if measuredFraming(fw) {
					if err != nil || sw != pivtest.SWFileNotFound {
						t.Errorf("GET DATA %s without PIN = %x, %04x, %v, want SW 6A82", tc.name, resp, sw, err)
					}
				} else if !errors.Is(err, fakeyk.ErrNotModeled) {
					t.Errorf("GET DATA %s without PIN = %x, %04x, %v, want ErrNotModeled", tc.name, resp, sw, err)
				}
			}
		})
	}
}
