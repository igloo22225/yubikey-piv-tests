package fakeyk

// Firmware543FIPS models a YubiKey 5C Nano FIPS with OTP, OATH, and OpenPGP
// enabled. FIDO is enabled over USB but not selectable over CCID, and YubiHSM
// Auth is supported but disabled (READ CONFIG tags 01 and 03). Every field
// follows the 95 hardware probes in testdata/hardware/5.4.3-fips.json, which
// reproduces their status words, response lengths, and derived facts; values
// it records only by length were observed in private unredacted captures: the
// attestation certificate's common names and validity dates, and the OTP
// status bytes of SELECT OTP (otpSelectTail). The isolated fragile object
// trials leave fragileObject at 0: overwriting and deleting a 134-byte object
// with a 3000-byte object written after it both completed cleanly, the only
// layout tried. commandsAgePIN was measured with GET VERSION as the
// intervening command, moveDelete with MOVE KEY only (INS F6, SW 6D00; DELETE
// KEY was not sent separately), and storage with the collector's object
// layout.
var Firmware543FIPS = &Firmware{
	version:              [3]byte{5, 4, 3},
	fips:                 true,
	fipsOID:              []byte{0x02, 0x01, 0x07},
	formFactor:           0x84,
	attestationCA:        true,
	otp:                  true,
	otpSelectTail:        []byte{0x01, 0x01, 0x00},
	openpgp:              featureSupported,
	hsmauth:              featureUnsupported,
	oath:                 featureSupported,
	fido:                 featureUnsupported,
	chunk:                256,
	moreZero:             true,
	framing:              featureSupported,
	serialInPIV:          true,
	metadata:             true,
	aesManagementKey:     true,
	tdesManagementKey:    true,
	defaultManagementAlg: alg3DES,
	pinPolicyNever:       true,
	logout:               true,
	wrongPINForgets:      true,
	commandsAgePIN:       true,
	maxCommand:           3072,
	storage:              51193,
	shortPUK:             featureSupported,
	rsa1024:              featureSupported,
	rsa2048:              featureSupported,
	rsa3072:              featureUnsupported,
	rsa4096:              featureUnsupported,
	mlkem:                featureUnsupported,
	ecdh:                 featureSupported,
	importKey:            featureSupported,
	moveDelete:           featureUnsupported,
	setPINRetries:        featureSupported,
	resetPreconditions:   featureSupported,
	oneWayMgmtAuth:       featureSupported,
	readConfig: &readConfigProfile{
		paged:        false,
		usbSupported: 0x033f,
		usbEnabled:   0x023b,
	},
}
