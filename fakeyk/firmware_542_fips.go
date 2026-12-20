package fakeyk

// Firmware542FIPS models a YubiKey 5C Nano FIPS with OTP and OATH enabled.
// OpenPGP is neither supported nor enabled over USB (READ CONFIG masks 0237
// and 0233), and neither YubiHSM Auth nor FIDO answers SELECT over CCID.
// Every field follows hardware measurements: the redacted report
// testdata/hardware/5.4.2-fips.json records the status words, response
// lengths, and derived facts of all 121 probes. Values that it records only
// by length or omits were observed in private unredacted captures: the
// attestation certificate's common names and validity dates (the fakeyk
// defaults), and the OTP status that follows the version in the SELECT OTP
// response (otpSelectTail). commandsAgePIN was measured with GET VERSION as
// the intervening command, and moveDelete with MOVE KEY only.
//
// fragileObject is the boundary of the data object trials, which tested each
// size once: with a newer object B of up to 2805 bytes, overwriting or
// deleting the older object A succeeded; with 2806 bytes or more, both
// operations lost A (an overwrite kept neither its old nor its new value)
// and left B intact. On Linux pcsc-lite, some of those triggers only lost
// their response, while the card kept answering on the same handle
// (overwrite at 2806, delete at 2812), and others made the card disappear
// until it reappeared on a new reader (delete at 2806, overwrite at 2812,
// and both at 3000). fakeyk models all of them as [ErrCrashed].
//
// Firmware542FIPS is omitted from [Firmwares] (like
// [Firmware437NotSupported]) because its measured OpenPGP-disabled
// configuration answers SELECT OpenPGP with SW 6A82, which the unmodified
// Apache-2.0 conformance/conformance_test.go requires to succeed.
var Firmware542FIPS = &Firmware{
	version:               [3]byte{5, 4, 2},
	fips:                  true,
	fipsOID:               []byte{0x02, 0x01, 0x04},
	formFactor:            0x84,
	attestationCA:         true,
	otp:                   true,
	otpSelectTail:         []byte{0x01, 0x01, 0x00},
	chunk:                 256,
	moreZero:              true,
	framing:               featureSupported,
	serialInPIV:           true,
	metadata:              true,
	aesManagementKey:      true,
	tdesManagementKey:     true,
	defaultManagementAlg:  alg3DES,
	ed25519:               false,
	x25519:                false,
	mldsa:                 false,
	pinPolicyNever:        true,
	fipsApprovedGate:      false,
	logout:                true,
	wrongPINForgets:       true,
	selectForgets:         false,
	failedSelectDeselects: false,
	commandsAgePIN:        true,
	maxCommand:            3072,
	storage:               51193,
	fragileObject:         2805,
	longPIN:               false,
	shortPUK:              featureSupported,
	pinComplexity:         false,
	rsa1024:               featureSupported,
	rsa2048:               featureSupported,
	rsa3072:               featureUnsupported,
	rsa4096:               featureUnsupported,
	mlkem:                 featureUnsupported,
	ecdh:                  featureSupported,
	importKey:             featureSupported,
	moveDelete:            featureUnsupported,
	setPINRetries:         featureSupported,
	resetPreconditions:    featureSupported,
	oneWayMgmtAuth:        featureSupported,
	openpgp:               featureUnsupported,
	hsmauth:               featureUnsupported,
	oath:                  featureSupported,
	fido:                  featureUnsupported,
	readConfig: &readConfigProfile{
		paged:        false,
		usbSupported: 0x0237,
		usbEnabled:   0x0233,
	},
}
