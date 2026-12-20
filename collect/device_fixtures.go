package collect

import (
	"bytes"
	"crypto/mlkem"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// Printed Information contents: a single name field with ten bytes of text.
const protectedObjectMarker string = "\x01\x0aPIV sample"

func protectedObjectWriteCommand() []byte {
	body := append(storageSelector(pivtest.ObjPrintedInfo), pivtest.EncodeTLV(0x53, []byte(protectedObjectMarker))...)
	return idShortCommand(0, pivtest.InsPutData, 0x3f, 0xff, body)
}

func devicePIN(v []byte) bool {
	switch string(v) {
	case "123456\xff\xff", "12345678", lifePIN, lifePUK, lifeUnblockedPIN, "01020304", "10203040", "23456789":
		return true
	}
	return false
}

// These values are not general VERIFY, UNBLOCK, or CHANGE credentials.
// Admit only the trial from that reference's marker and its reverse proof.
func deviceCredentialRuleChange(cmd []byte) bool {
	const pin = "\x00\x24\x00\x80\x10"
	const puk = "\x00\x24\x00\x81\x10"
	const pinSix, pukSix, repeated = "246813\xff\xff", "582741\xff\xff", "11111111"
	switch string(cmd) {
	case pin + lifePIN + pinSix, pin + pinSix + lifePIN,
		pin + lifePIN + repeated, pin + repeated + lifePIN,
		puk + lifePUK + pukSix, puk + pukSix + lifePUK,
		puk + lifePUK + repeated, puk + repeated + lifePUK:
		return true
	}
	return false
}

func deviceManagementLength(alg byte) int {
	switch alg {
	case 0x03, 0x0a:
		return 24
	case 0x08:
		return 16
	case 0x0c:
		return 32
	}
	return 0
}

// Validate the complete short GENERATE AC template (algorithm, optionally
// PIN and touch policy). Unknown tags or ambiguous duplicate fields are not
// reviewable policy fixtures.
func deviceGenerate(slot byte, b []byte) bool {
	// Explicit PIN Never is reviewed only for the P-256 policy comparison
	// on the disposable authentication slot, with explicit touch Never.
	if slot == 0x9a && bytes.Equal(b, []byte{0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 1, 0xab, 1, 1}) {
		return true
	}
	if len(b) != 5 && len(b) != 11 || b[0] != 0xac || int(b[1]) != len(b)-2 || b[2] != 0x80 || b[3] != 1 {
		return false
	}
	switch b[4] {
	case 0x05, 0x07, 0x16, 0x11, 0x14, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe6, 0xe7:
	default:
		return false
	}
	return len(b) == 5 || b[5] == 0xaa && b[6] == 1 && (b[7] == 2 || b[7] == 3) && b[8] == 0xab && b[9] == 1 && (b[10] == 1 || b[10] == 2)
}

func deviceRSASize(alg byte) int {
	switch alg {
	case 0x07:
		return 256
	case 0x05:
		return 384
	case 0x16:
		return 512
	}
	return 0
}

// Pool membership is narrower than the single-slot lifecycle fixtures. A
// future signing algorithm in deviceRSASize must not widen the pool guard.
func deviceResidentRSA(alg byte) bool { return alg == 0x07 || alg == 0x05 || alg == 0x16 }

func deviceRSASlot(slot, alg byte) bool {
	return slot == pivtest.SlotSignature || residentSlot(slot) && deviceResidentRSA(alg)
}

// deviceRSARequest is the single PKCS#1 signature fixture allowed to span
// command APDUs. Every fragment, including the final bytes, must match it;
// it cannot turn into an arbitrary raw RSA request on a card.
func deviceRSARequest(alg byte) []byte {
	n := deviceRSASize(alg)
	if n == 0 {
		return nil
	}
	em, _ := lifeRSAFixture(n)
	return pivtest.EncodeTLV(0x7c, append([]byte{0x82, 0}, pivtest.EncodeTLV(0x81, em)...))
}

func deviceAuthenticate(p deviceCommand) bool {
	if p.p2 == 0x9c && p.p1 == 0x06 {
		em, _ := lifeRSAFixture(128)
		return bytes.Equal(p.data, pivtest.EncodeTLV(0x7c, append([]byte{0x82, 0}, pivtest.EncodeTLV(0x81, em)...)))
	}
	if p.p2 == 0x9d && (p.p1 == 0xe6 || p.p1 == 0xe7) {
		// Single extended APDU, standard ciphertext size, one empty response
		// field and one ciphertext field. Never enable this on a chained GA.
		n := mlkem.CiphertextSize768
		if p.p1 == 0xe7 {
			n = mlkem.CiphertextSize1024
		}
		outer := n + 6
		header := []byte{0x7c, 0x82, byte(outer >> 8), byte(outer), 0x82, 0, 0x86, 0x82, byte(n >> 8), byte(n)}
		return len(p.data) == len(header)+n && bytes.HasPrefix(p.data, header)
	}
	if deviceRSASlot(p.p2, p.p1) {
		if rsa := deviceRSARequest(p.p1); rsa != nil {
			return bytes.Equal(p.data, rsa)
		}
	}
	// All remaining fixtures have one short 7c wrapper.
	if len(p.data) < 4 || p.data[0] != 0x7c || p.data[1] >= 128 || int(p.data[1]) != len(p.data)-2 {
		return false
	}
	b := p.data[2:]
	if p.p2 == 0x9b {
		if deviceManagementLength(p.p1) == 0 {
			return false
		}
		n := 16
		if p.p1 == 3 {
			n = 8
		}
		switch len(b) {
		case 2:
			return (b[0] == 0x80 || b[0] == 0x81) && b[1] == 0
		case 2 + n:
			return b[0] == 0x82 && int(b[1]) == n
		case 4 + 2*n:
			return b[0] == 0x80 && int(b[1]) == n && b[2+n] == 0x81 && int(b[3+n]) == n
		}
		return false
	}
	if len(b) < 4 || b[0] != 0x82 || b[1] != 0 {
		return false
	}
	b = b[2:]
	if p.p2 == 0x9d && b[0] == 0x85 && int(b[1]) == len(b)-2 {
		switch p.p1 {
		case 0x11:
			return len(b) == 67 && b[2] == 4
		case 0x14:
			return len(b) == 99 && b[2] == 4
		case 0xe1:
			return len(b) == 34
		}
		return false
	}
	if !deviceKeySlot(p.p2) {
		// The additional retired slots used by the resident probe accept
		// only these two SHA-256 signing fixtures, bound to this exact slot.
		if residentSlot(p.p2) && p.p1 == pivtest.AlgECCP256 && len(b) == 34 && b[0] == 0x81 && b[1] == 32 {
			before, after := residentDigest(p.p2, "before_storage"), residentDigest(p.p2, "after_storage")
			return bytes.Equal(b[2:], before[:]) || bytes.Equal(b[2:], after[:])
		}
		return false
	}
	if p.p1 >= 0xe2 && p.p1 <= 0xe4 && bytes.HasPrefix(b, []byte("\x87\x0fPIV conformance")) {
		b = b[17:]
	}
	if len(b) < 2 || b[0] != 0x81 || int(b[1]) != len(b)-2 {
		return false
	}
	switch p.p1 {
	case 0x11:
		return len(b) == 34
	case 0x14:
		return len(b) == 50
	case 0xe0, 0xe2, 0xe3, 0xe4:
		return string(b[2:]) == "PIV synthetic signature fixture 1" || string(b[2:]) == "PIV synthetic signature fixture 2"
	}
	return false
}
