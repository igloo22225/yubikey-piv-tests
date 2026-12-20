package fakeyk

import "time"

// Firmware574 models a YubiKey 5C (USB-C keychain) with OTP and OATH
// disabled. The hardware report testdata/hardware/5.7.4.json measures it
// with 93 probes: 80 functional probes of its identity, READ CONFIG,
// attestation certificate, applications, APDU framing, credentials,
// management keys (including one-way authentication), algorithms, PIN and
// touch policies, data object storage, PC/SC sharing, and the IMPORT KEY,
// MOVE KEY, DELETE KEY, and SET PIN RETRIES commands; and 13 P probes of its
// PIN session rules (logout, wrongPINForgets, selectForgets,
// failedSelectDeselects, and commandsAgePIN), credential rules (longPIN,
// shortPUK, and pinComplexity), explicit PINPolicyNever, both the GENERATE
// and the GET DATA halves of fipsApprovedGate (false), and RESET
// preconditions (resetPreconditions). The redacted report reproduces their
// status words, response lengths, and derived facts; values it records only
// by length or omits were observed in the private unredacted capture: the
// attestation certificate's common names and validity dates, and the READ
// CONFIG part number (tag 13). The report has no G.fragile_* trial, so
// fragileObject = 0 (no crash) is carried, not measured on 5.7.4: it
// follows the clean 3000-byte overwrite and delete trials on 5.4.3 hardware
// (testdata/hardware/5.4.3-fips.json).
var Firmware574 = &Firmware{
	version:              [3]byte{5, 7, 4},
	formFactor:           0x03,
	attestationCA:        true,
	openpgp:              featureSupported,
	hsmauth:              featureSupported,
	oath:                 featureUnsupported,
	fido:                 featureUnsupported,
	chunk:                256,
	moreZero:             true,
	framing:              featureSupported,
	serialInPIV:          true,
	metadata:             true,
	aesManagementKey:     true,
	tdesManagementKey:    true,
	defaultManagementAlg: algAES192,
	ed25519:              true,
	x25519:               true,
	pinPolicyNever:       true,
	logout:               true,
	wrongPINForgets:      true,
	maxCommand:           3072,
	storage:              51193,
	shortPUK:             featureSupported,
	rsa1024:              featureSupported,
	rsa2048:              featureSupported,
	rsa3072:              featureSupported,
	rsa4096:              featureSupported,
	mlkem:                featureUnsupported,
	ecdh:                 featureSupported,
	importKey:            featureSupported,
	moveDelete:           featureSupported,
	setPINRetries:        featureSupported,
	resetPreconditions:   featureSupported,
	oneWayMgmtAuth:       featureSupported,
	attestSubject:        "YubiKey PIV Attestation",
	attestIssuer:         "Yubico PIV Attestation B 1",
	attestNotBefore:      time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC),
	attestNotAfter:       time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	readConfig: &readConfigProfile{
		paged:        true,
		usbSupported: 0x033f,
		usbEnabled:   0x031e,
		partNumber:   "78CLUFX5000P",
	},
}
