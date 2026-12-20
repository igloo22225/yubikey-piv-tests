package conformance_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"errors"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// openWithTestCredentials replaces the factory PIN, PUK, and management key
// of tg with testPIN and testKey, and returns a connection after a card
// reset, with neither the PIN nor the management key authenticated.
func openWithTestCredentials(t *testing.T, tg target) *pivtest.Conn {
	t.Helper()
	yk := tg.open(t)
	setCredentials(t, yk)
	if err := yk.Close(smartcard.ResetCard); err != nil {
		t.Fatal(err)
	}
	return tg.open(t)
}

// setPINRetriesFirmwares are the firmware profiles whose hardware performs SET
// PIN RETRIES (C.set_pin_retries).
var setPINRetriesFirmwares = []*fakeyk.Firmware{fakeyk.Firmware524, fakeyk.Firmware542FIPS, fakeyk.Firmware543FIPS, fakeyk.Firmware574}

// TestSetPINRetries checks SET PIN RETRIES against hardware probe
// C.set_pin_retries. With the management key and the PIN authenticated, the
// command resets the PIN and PUK to their factory values with the new retry
// limits, and those limits last until RESET. Hardware reported the limits
// only through the tries left after wrong credentials, so GET METADATA of the
// PIN and PUK fails closed while custom limits are set.
func TestSetPINRetries(t *testing.T) {
	for _, fw := range setPINRetriesFirmwares {
		t.Run(fw.String(), func(t *testing.T) {
			testSetPINRetries(t, fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS))
		})
	}
}

func testSetPINRetries(t *testing.T, tg target) {
	yk := tg.open(t)
	setCredentials(t, yk)
	if err := yk.SetPINRetries(testKey, testPIN, 4, 5); err != nil {
		t.Fatalf("SetPINRetries(4, 5): %v", err)
	}
	// Firmware before 5.3 has no GET METADATA.
	metadata := tg.atLeast(5, 3)
	wantMetaUnmodeled := func(what string) {
		t.Helper()
		if !metadata {
			return
		}
		for _, ref := range []byte{pivtest.KeyPIN, pivtest.KeyPUK} {
			if m, err := yk.PINMetadata(ref); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("%s: PINMetadata(%#02x) = %+v, %v, want ErrNotModeled", what, ref, m, err)
			}
		}
	}
	wantMetaUnmodeled("after SetPINRetries")

	// The former custom credentials are rejected and use up a try of the new
	// limits: 4 PIN tries and 5 PUK tries.
	mustAuthError(t, "VerifyPIN with the former PIN", yk.VerifyPIN(testPIN), 3)
	mustAuthError(t, "ChangePUK with the former PUK", yk.ChangePUK(testPIN, "87654321"), 4)

	// The factory credentials work and restore every try, so the next wrong
	// credential again leaves one try fewer than the new limits.
	if err := yk.VerifyPIN(pivtest.DefaultPIN); err != nil {
		t.Fatalf("VerifyPIN with the factory PIN: %v", err)
	}
	mustAuthError(t, "VerifyPIN with a wrong PIN after the factory PIN", yk.VerifyPIN(testPIN), 3)
	if err := yk.ChangePUK(pivtest.DefaultPUK, testPIN); err != nil {
		t.Fatalf("ChangePUK from the factory PUK: %v", err)
	}
	mustAuthError(t, "ChangePUK with a wrong PUK after the factory PUK", yk.ChangePUK("87654321", testPIN), 4)
	wantMetaUnmodeled("after restoring the tries")

	if err := yk.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if metadata {
		factory := pivtest.PINMeta{Default: true, MaxRetries: 3, Remaining: 3}
		wantPINMeta(t, yk, "after Reset", pivtest.KeyPIN, factory)
		wantPINMeta(t, yk, "after Reset", pivtest.KeyPUK, factory)
	}
	mustAuthError(t, "VerifyPIN with a wrong PIN after Reset", yk.VerifyPIN(testPIN), 2)
	mustAuthError(t, "ChangePUK with a wrong PUK after Reset", yk.ChangePUK("87654321", testPIN), 2)
}

// TestSetPINRetriesDenied checks SET PIN RETRIES on 5.7.4 FIPS against
// hardware probe C.set_pin_retries: with every credential changed, the
// management key authenticated, and the PIN verified, the command answers
// SW 6985 and keeps the PIN, the PUK, and their retry limits.
func TestSetPINRetriesDenied(t *testing.T) {
	yk := fakeTarget(t, fakeyk.Firmware574FIPS, 12345678, fakeyk.PCSCProfileMacOS).open(t)
	setCredentials(t, yk)
	if err := yk.SetPINRetries(testKey, testPIN, 4, 5); !errors.Is(err, pivtest.SWError(pivtest.SWConditionsNotMet)) {
		t.Fatalf("SetPINRetries(4, 5) = %v, want SW 6985", err)
	}
	kept := pivtest.PINMeta{MaxRetries: 3, Remaining: 3}
	wantPINMeta(t, yk, "after the denied command", pivtest.KeyPIN, kept)
	wantPINMeta(t, yk, "after the denied command", pivtest.KeyPUK, kept)
	mustAuthError(t, "VerifyPIN with the factory PIN", yk.VerifyPIN(pivtest.DefaultPIN), 2)
	mustAuthError(t, "ChangePUK from the factory PUK", yk.ChangePUK(pivtest.DefaultPUK, "87654321"), 2)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Errorf("VerifyPIN with the kept PIN: %v", err)
	}
	if err := yk.ChangePUK(testPIN, "87654321"); err != nil {
		t.Errorf("ChangePUK from the kept PUK: %v", err)
	}
}

// TestSetPINRetriesFailsClosed checks that SET PIN RETRIES fails with
// ErrNotModeled and leaves the PIN and PUK unchanged in every case hardware
// was not measured: legacy firmware without a profile for the command,
// factory credentials on 5.7.4 FIPS (where hardware was measured only with
// every credential changed), and, on firmware that models the command,
// missing management key or PIN authentication, retry counts of 0 or above
// 15, and a command with data. Firmware before 5.3 has no GET METADATA to
// report the PIN and PUK, which the fake leaves unchanged by failing closed.
func TestSetPINRetriesFailsClosed(t *testing.T) {
	setRetries := func(pinTries, pukTries byte) []byte {
		return []byte{0x00, pivtest.InsSetPINRetries, pinTries, pukTries, 0x00}
	}
	type input struct {
		name      string
		mgmt, pin bool // authenticate the management key and verify the PIN first
		cmd       []byte
	}
	measured := []input{{"MeasuredInput", true, true, setRetries(4, 5)}}
	unmeasured := []input{
		{"NoAuthentication", false, false, setRetries(4, 5)},
		{"ManagementKeyOnly", true, false, setRetries(4, 5)},
		{"PINOnly", false, true, setRetries(4, 5)},
		{"ZeroPINTries", true, true, setRetries(0, 5)},
		{"ZeroPUKTries", true, true, setRetries(4, 0)},
		{"SixteenPINTries", true, true, setRetries(16, 5)},
		{"SixteenPUKTries", true, true, setRetries(4, 16)},
		{"WithData", true, true, []byte{0x00, pivtest.InsSetPINRetries, 4, 5, 0x01, 0x00}},
	}
	type profile struct {
		name string
		fw   *fakeyk.Firmware
		// changed replaces the factory credentials with the test ones first,
		// as the hardware probe did.
		changed bool
		inputs  []input
	}
	profiles := []profile{
		{"UnmodeledFirmware", fakeyk.Firmware571, false, measured},
		{"FIPSFactoryCredentials", fakeyk.Firmware574FIPS, false, measured},
		{fakeyk.Firmware574FIPS.String(), fakeyk.Firmware574FIPS, true, unmeasured},
	}
	for _, fw := range setPINRetriesFirmwares {
		profiles = append(profiles, profile{fw.String(), fw, false, unmeasured})
	}
	for _, tc := range profiles {
		for _, in := range tc.inputs {
			t.Run(tc.name+"/"+in.name, func(t *testing.T) {
				tg := fakeTarget(t, tc.fw, 12345678, fakeyk.PCSCProfileMacOS)
				var yk *pivtest.Conn
				pin, mgmtKey := pivtest.DefaultPIN, pivtest.DefaultMgmtKey
				if tc.changed {
					yk, pin, mgmtKey = openWithTestCredentials(t, tg), testPIN, testKey
				} else {
					yk = tg.open(t)
				}
				if in.mgmt {
					if err := yk.AuthMgmt(mgmtKey); err != nil {
						t.Fatal(err)
					}
				}
				if in.pin {
					if err := yk.VerifyPIN(pin); err != nil {
						t.Fatal(err)
					}
				}
				if _, sw, err := yk.Transmit(in.cmd); !errors.Is(err, fakeyk.ErrNotModeled) {
					t.Errorf("% x = SW %04x, %v, want ErrNotModeled", in.cmd, sw, err)
				}
				if tg.atLeast(5, 3) {
					unchanged := pivtest.PINMeta{Default: !tc.changed, MaxRetries: 3, Remaining: 3}
					wantPINMeta(t, yk, "after the refused command", pivtest.KeyPIN, unchanged)
					wantPINMeta(t, yk, "after the refused command", pivtest.KeyPUK, unchanged)
				}
			})
		}
	}
}

// TestFIPSFactoryCredentialRestoration checks, against hardware probe
// C.fips_factory_credentials, that 5.7.4 FIPS firmware refuses with SW 6985
// to change the PIN back to the factory PIN or the PUK back to the factory
// PUK, and keeps the current ones.
func TestFIPSFactoryCredentialRestoration(t *testing.T) {
	yk := fakeTarget(t, fakeyk.Firmware574FIPS, 12345678, fakeyk.PCSCProfileMacOS).open(t)
	setCredentials(t, yk)
	refused := pivtest.SWError(pivtest.SWConditionsNotMet)
	if err := yk.ChangePIN(testPIN, pivtest.DefaultPIN); !errors.Is(err, refused) {
		t.Errorf("ChangePIN to the factory PIN: %v, want SW 6985", err)
	}
	if err := yk.ChangePUK(testPIN, pivtest.DefaultPUK); !errors.Is(err, refused) {
		t.Errorf("ChangePUK to the factory PUK: %v, want SW 6985", err)
	}
	kept := pivtest.PINMeta{MaxRetries: 3, Remaining: 3}
	wantPINMeta(t, yk, "after the refused changes", pivtest.KeyPIN, kept)
	wantPINMeta(t, yk, "after the refused changes", pivtest.KeyPUK, kept)
	if err := yk.VerifyPIN(testPIN); err != nil {
		t.Errorf("VerifyPIN with the kept PIN: %v", err)
	}
	if err := yk.ChangePUK(testPIN, "84629513"); err != nil {
		t.Errorf("ChangePUK from the kept PUK: %v", err)
	}
}

// TestOneWayManagementAuth checks one-way management key authentication on
// every measured firmware against hardware probe D.one_way. Answering the
// challenge from 7C{81 00} with 7C{82 <encrypted challenge>} returns an empty
// 9000 and authorizes SET MANAGEMENT KEY. The test rotates the key from the
// factory one (3DES before 5.7, AES-192 on 5.7) through every management key
// algorithm of the firmware (5.2.4 has only 3DES, D.rotate_aes*; 5.7.4 FIPS
// refuses 3DES, D.rotate_3des), authenticating one-way with each key in turn.
func TestOneWayManagementAuth(t *testing.T) {
	type mgmtKey struct {
		alg byte
		key []byte
	}
	factory := mgmtKey{pivtest.AlgAES192, pivtest.DefaultMgmtKey}
	factory3DES := mgmtKey{pivtest.Alg3DES, pivtest.DefaultMgmtKey}
	aes128 := mgmtKey{pivtest.AlgAES128, bytes.Repeat([]byte{0x11, 0x12}, 8)}
	aes192 := mgmtKey{pivtest.AlgAES192, bytes.Repeat([]byte{0x41, 0x42, 0x43}, 8)}
	aes256 := mgmtKey{pivtest.AlgAES256, bytes.Repeat([]byte{0x21, 0x22}, 16)}
	tdes := mgmtKey{pivtest.Alg3DES, bytes.Repeat([]byte{0x31, 0x32, 0x33}, 8)}
	for _, tc := range []struct {
		fw   *fakeyk.Firmware
		keys []mgmtKey
	}{
		{fakeyk.Firmware524, []mgmtKey{factory3DES, tdes, factory3DES}},
		{fakeyk.Firmware542FIPS, []mgmtKey{factory3DES, aes128, aes192, aes256, tdes, factory3DES}},
		{fakeyk.Firmware543FIPS, []mgmtKey{factory3DES, aes128, aes192, aes256, tdes, factory3DES}},
		{fakeyk.Firmware574, []mgmtKey{factory, aes128, aes256, tdes, factory}},
		{fakeyk.Firmware574FIPS, []mgmtKey{factory, aes128, aes256, factory}},
	} {
		t.Run(tc.fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, tc.fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			keys := tc.keys
			if sw, err := setMgmtKeyInSession(yk, keys[1].alg, keys[1].key); err != nil || sw != pivtest.SWSecurityStatus {
				t.Fatalf("SET MANAGEMENT KEY before authentication: SW %04x, %v, want 6982", sw, err)
			}
			for i, cur := range keys[:len(keys)-1] {
				next := keys[i+1]
				if err := yk.AuthMgmtOneWay(cur.alg, cur.key); err != nil {
					t.Fatalf("AuthMgmtOneWay with algorithm %#02x: %v", cur.alg, err)
				}
				if sw, err := setMgmtKeyInSession(yk, next.alg, next.key); err != nil || sw != pivtest.SWOK {
					t.Fatalf("SET MANAGEMENT KEY to algorithm %#02x after one-way authentication with %#02x: SW %04x, %v, want 9000", next.alg, cur.alg, sw, err)
				}
				if alg, err := yk.MgmtKeyAlg(); err != nil || alg != next.alg {
					t.Fatalf("MgmtKeyAlg() after rotating = %#02x, %v, want %#02x", alg, err, next.alg)
				}
			}
			if err := yk.AuthMgmt(keys[len(keys)-1].key); err != nil {
				t.Errorf("mutual authentication with the last key of the rotation: %v", err)
			}
		})
	}
}

// TestOneWayChallengeAcrossGetResponse checks that GET RESPONSE, which
// continues the command that requested the challenge, keeps the challenge
// pending: a challenge read in two parts can still be answered.
func TestOneWayChallengeAcrossGetResponse(t *testing.T) {
	for _, fw := range measuredFirmwares {
		t.Run(fw.String(), func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			alg := factoryMgmtAlg(t, yk)
			// Le 05 truncates the 7C{81 challenge} response (12 bytes with
			// 3DES, 20 with AES-192), leaving 61xx.
			resp, sw, err := yk.Transmit(append(oneWayAPDU(alg, 0x81, nil), 0x05))
			if err != nil || sw != pivtest.SWOK {
				t.Fatalf("one-way challenge request with Le 05: SW %04x, %v, want 9000", sw, err)
			}
			challenge := oneWayChallenge(t, resp)
			answer := oneWayAnswer(t, alg, pivtest.DefaultMgmtKey, challenge)
			if _, sw, err := yk.Transmit(oneWayAPDU(alg, 0x82, answer)); err != nil || sw != pivtest.SWOK {
				t.Fatalf("answer to a challenge read with GET RESPONSE: SW %04x, %v, want 9000", sw, err)
			}
			if sw, err := setMgmtKeyInSession(yk, alg, testKey); err != nil || sw != pivtest.SWOK {
				t.Errorf("SET MANAGEMENT KEY after one-way authentication: SW %04x, %v, want 9000", sw, err)
			}
		})
	}
}

// TestOneWayManagementAuthFailsClosed checks that one-way management key
// authentication fails with ErrNotModeled in every case hardware was not
// measured: a wrong response, an answer without a pending challenge or of
// the wrong length, and legacy firmware without a one-way profile. Only the
// command right after the challenge can answer it: any other PIV command in
// between, valid or not, even one refused for exceeding the command size
// limit, consumes the challenge, so the right answer afterwards fails closed
// and leaves the management key unauthenticated, even though it was
// authenticated before the challenge. Every measured firmware is checked with
// its factory management key.
func TestOneWayManagementAuthFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interrupt func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte)
	}{
		{"WrongResponse", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			wrong := oneWayAnswer(t, alg, testKey, challenge)
			if _, sw, err := yk.Transmit(oneWayAPDU(alg, 0x82, wrong)); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("challenge encrypted with the wrong key: SW %04x, %v, want ErrNotModeled", sw, err)
			}
		}},
		{"WrongLength", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			short := challenge[:len(challenge)/2]
			if _, sw, err := yk.Transmit(oneWayAPDU(alg, 0x82, short)); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("%d-byte answer to a %d-byte challenge: SW %04x, %v, want ErrNotModeled", len(short), len(challenge), sw, err)
			}
		}},
		{"WrongAlgorithm", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			right := oneWayAnswer(t, alg, pivtest.DefaultMgmtKey, challenge)
			if _, sw, err := yk.Transmit(oneWayAPDU(pivtest.AlgAES128, 0x82, right)); err == nil && sw == pivtest.SWOK {
				t.Error("right answer sent for algorithm AES-128: SW 9000, want a refusal")
			}
		}},
		{"MalformedTemplate", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			// The 82 TLV claims 16 bytes, but its 7C template ends.
			cmd := shortAPDU(pivtest.InsAuthenticate, alg, pivtest.KeyManagement, []byte{0x7c, 0x02, 0x82, 0x10})
			if _, sw, err := yk.Transmit(cmd); err == nil && sw == pivtest.SWOK {
				t.Error("malformed 7C template: SW 9000, want a refusal")
			}
		}},
		{"GetVersion", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			if err := yk.Ping(); err != nil {
				t.Fatalf("GET VERSION: %v", err)
			}
		}},
		{"SelectPIV", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			if err := yk.SelectPIV(); err != nil {
				t.Fatalf("SELECT PIV: %v", err)
			}
		}},
		{"OversizedInterveningCommand", func(t *testing.T, yk *pivtest.Conn, alg byte, challenge []byte) {
			// A 3064-byte value makes a chained 3073-byte PUT DATA, whose last
			// part exceeds the 3072-byte command limit (TestPutDataSizeCeiling).
			if err := yk.PutObject(nil, probeObject, patternedValue(0x02, 3064)); !errors.Is(err, pivtest.SWError(pivtest.SWWrongLength)) {
				t.Fatalf("3073-byte PUT DATA: %v, want SW 6700", err)
			}
		}},
	} {
		for _, fw := range measuredFirmwares {
			t.Run(fw.String()+"/"+tc.name, func(t *testing.T) {
				yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
				alg := factoryMgmtAlg(t, yk)
				if err := yk.AuthMgmt(pivtest.DefaultMgmtKey); err != nil {
					t.Fatal(err)
				}
				challenge := requestOneWayChallenge(t, yk, alg)
				tc.interrupt(t, yk, alg, challenge)
				right := oneWayAnswer(t, alg, pivtest.DefaultMgmtKey, challenge)
				if _, sw, err := yk.Transmit(oneWayAPDU(alg, 0x82, right)); !errors.Is(err, fakeyk.ErrNotModeled) {
					t.Errorf("right answer to the consumed challenge: SW %04x, %v, want ErrNotModeled", sw, err)
				}
				if sw, err := setMgmtKeyInSession(yk, alg, testKey); err != nil || sw != pivtest.SWSecurityStatus {
					t.Errorf("SET MANAGEMENT KEY after the consumed challenge: SW %04x, %v, want 6982", sw, err)
				}
			})
		}
	}

	for _, fw := range measuredFirmwares {
		t.Run(fw.String()+"/NoPendingChallenge", func(t *testing.T) {
			yk := fakeTarget(t, fw, 12345678, fakeyk.PCSCProfileMacOS).open(t)
			alg := factoryMgmtAlg(t, yk)
			// An answer of the algorithm's block size, which only the missing
			// challenge makes wrong.
			size := aes.BlockSize
			if alg == pivtest.Alg3DES {
				size = des.BlockSize
			}
			answer := make([]byte, size)
			if _, sw, err := yk.Transmit(oneWayAPDU(alg, 0x82, answer)); !errors.Is(err, fakeyk.ErrNotModeled) {
				t.Errorf("answer without a challenge: SW %04x, %v, want ErrNotModeled", sw, err)
			}
		})
	}

	t.Run("UnmodeledFirmware", func(t *testing.T) {
		yk := fakeTarget(t, fakeyk.Firmware571, 12345678, fakeyk.PCSCProfileMacOS).open(t)
		if err := yk.AuthMgmtOneWay(pivtest.AlgAES192, pivtest.DefaultMgmtKey); !errors.Is(err, fakeyk.ErrNotModeled) {
			t.Errorf("AuthMgmtOneWay on %v: %v, want ErrNotModeled", fakeyk.Firmware571, err)
		}
	})
}

// factoryMgmtAlg returns the algorithm of the factory management key of yk:
// 3DES before 5.7, and AES-192 from 5.7.
func factoryMgmtAlg(t *testing.T, yk *pivtest.Conn) byte {
	t.Helper()
	alg, err := yk.MgmtKeyAlg()
	if err != nil {
		t.Fatal(err)
	}
	return alg
}

// wantPINMeta checks the PIN or PUK metadata reported by GET METADATA.
func wantPINMeta(t *testing.T, yk *pivtest.Conn, what string, ref byte, want pivtest.PINMeta) {
	t.Helper()
	if m, err := yk.PINMetadata(ref); err != nil || m != want {
		t.Errorf("%s: PINMetadata(%#02x) = %+v, %v, want %+v", what, ref, m, err, want)
	}
}

// setMgmtKeyAPDU returns the SET MANAGEMENT KEY command for key of alg.
func setMgmtKeyAPDU(alg byte, key []byte) []byte {
	return shortAPDU(pivtest.InsSetManagement, 0xff, 0xff, append([]byte{alg, pivtest.KeyManagement, byte(len(key))}, key...))
}

// setMgmtKeyInSession sends SET MANAGEMENT KEY without authenticating first,
// relying on the session's existing management key authentication.
func setMgmtKeyInSession(yk *pivtest.Conn, alg byte, key []byte) (uint16, error) {
	_, sw, err := yk.Transmit(setMgmtKeyAPDU(alg, key))
	return sw, err
}

// oneWayAPDU returns a management key GENERAL AUTHENTICATE command whose 7C
// template holds the single TLV tag with value.
func oneWayAPDU(alg byte, tag uint, value []byte) []byte {
	return shortAPDU(pivtest.InsAuthenticate, alg, pivtest.KeyManagement, pivtest.EncodeTLV(0x7c, pivtest.EncodeTLV(tag, value)))
}

// oneWayAnswer returns challenge encrypted with the management key of
// algorithm alg, the answer that completes one-way authentication.
func oneWayAnswer(t *testing.T, alg byte, key, challenge []byte) []byte {
	t.Helper()
	var block cipher.Block
	var err error
	if alg == pivtest.Alg3DES {
		block, err = des.NewTripleDESCipher(key)
	} else {
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(challenge) != block.BlockSize() {
		t.Fatalf("one-way challenge %x, want %d bytes", challenge, block.BlockSize())
	}
	answer := make([]byte, len(challenge))
	block.Encrypt(answer, challenge)
	return answer
}

// requestOneWayChallenge sends 7C{81 00}, the first step of one-way
// management key authentication, and returns the card's challenge.
func requestOneWayChallenge(t *testing.T, yk *pivtest.Conn, alg byte) []byte {
	t.Helper()
	resp, sw, err := yk.Transmit(oneWayAPDU(alg, 0x81, nil))
	if err != nil || sw != pivtest.SWOK {
		t.Fatalf("one-way challenge request: SW %04x, %v, want 9000", sw, err)
	}
	return oneWayChallenge(t, resp)
}

// oneWayChallenge returns the challenge in the 7C{81 challenge} response to
// a one-way challenge request.
func oneWayChallenge(t *testing.T, resp []byte) []byte {
	t.Helper()
	outer, err := pivtest.ParseTLVs(resp)
	if err != nil || len(outer) != 1 || outer[0].Tag != 0x7c {
		t.Fatalf("one-way challenge response %x (%v), want a single 7C template", resp, err)
	}
	inner, err := pivtest.ParseTLVs(outer[0].Value)
	if err != nil || len(inner) != 1 || inner[0].Tag != 0x81 {
		t.Fatalf("one-way challenge response %x (%v), want 7C{81 challenge}", resp, err)
	}
	return inner[0].Value
}
