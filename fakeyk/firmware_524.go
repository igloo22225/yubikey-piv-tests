package fakeyk

// Firmware524 models a YubiKey 5 NFC running firmware 5.2.4, with NFC enabled
// and an OTP application that is not selectable over CCID (answers SELECT
// with SW 6A82). Every field follows hardware measurements: the redacted
// report testdata/hardware/5.2.4.json holds all 121 probes, with their status
// words, response lengths, and derived facts, including the PIN session,
// credential, and RESET rules (P probes) and the fragile data object trials
// (G.fragile_*).
// The device attestation certificate's common names and validity dates, which
// the report records only by structure, were observed in private unredacted
// captures and equal fakeyk's defaults.
//
// The fragile data object trials store a 134-byte object A, then an N-byte
// object B, and overwrite or delete A. Both operations are clean for N up to
// 2805 bytes. From 2806 bytes, both fail on Linux pcsc-lite with
// SCARD_E_NOT_TRANSACTED, A is lost, and B stays intact. The collector
// classified the overwrites as crashes, after which the card took from about
// a second to over 80 seconds to answer again, but the deletes only as lost
// responses: a new connection to the same reader reached the card within 3
// seconds. A lost A is what a delete should leave, so those trials cannot
// tell whether the card crashed; fakeyk models both operations uniformly with
// [ErrCrashed] (fragileObject).
var Firmware524 = &Firmware{
	version:               [3]byte{5, 2, 4},
	formFactor:            0x01,
	attestationCA:         false,
	otp:                   false,
	chunk:                 256,
	moreZero:              true,
	framing:               featureSupported,
	serialInPIV:           true,
	metadata:              false,
	aesManagementKey:      false,
	tdesManagementKey:     true,
	defaultManagementAlg:  alg3DES,
	ed25519:               false,
	x25519:                false,
	mldsa:                 false,
	pinPolicyNever:        true,
	fipsApprovedGate:      false,
	logout:                true,
	wrongPINForgets:       false,
	selectForgets:         false,
	failedSelectDeselects: false,
	commandsAgePIN:        true,
	maxCommand:            3072,
	storage:               51193,
	fragileObject:         2805,
	longPIN:               false,
	shortPUK:              featureSupported,
	pinComplexity:         false,
	functionNotSupported:  false,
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
	openpgp:               featureSupported,
	hsmauth:               featureUnsupported,
	oath:                  featureSupported,
	fido:                  featureUnsupported,
	readConfig: &readConfigProfile{
		paged:        false,
		usbSupported: 0x023f,
		usbEnabled:   0x023b,
		nfcSupported: 0x023f,
		nfcEnabled:   0x0202,
	},
}
