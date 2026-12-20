package fakeyk

import "time"

// Firmware574FIPS models a YubiKey 5C Nano FIPS with OTP and OATH
// disabled. The redacted hardware report testdata/hardware/5.7.4-fips.json
// measures it directly with 93 probes. The 80 functional probes cover the
// identity, READ CONFIG, attestation certificate, storage, algorithms,
// applications, APDU framing, one-way management key authentication,
// refusal to restore the factory PIN and PUK, and the IMPORT KEY, MOVE
// KEY, DELETE KEY, and SET PIN RETRIES commands; one of them,
// H.idle_lifecycle, is a PC/SC lifecycle probe that does not isolate
// firmware behavior. The 13 P probes cover the profile rules: the PIN
// session rules (logout, wrongPINForgets, selectForgets,
// failedSelectDeselects, and commandsAgePIN); the PIN and PUK length and
// repeated-byte rules (longPIN and pinComplexity, P.credential_rules); the
// refused explicit PIN policy never (pinPolicyNever, P.explicit_never);
// both halves of fipsApprovedGate, GENERATE (P.provisioning) and
// PIN-protected GET DATA (P.protected_object); and the RESET preconditions
// (resetPreconditions, P.reset_*). The report reproduces their status
// words, response lengths, and derived facts; values it records only by
// length or omits were observed in private unredacted captures: the
// attestation certificate's common names and validity dates, its RSA
// signature algorithm identifiers without NULL parameters
// (attestOmitSigAlgNull), and the READ CONFIG part number (tag 13).
// shortPUK stays unmodeled because longPIN rejects shorter PUKs with SW
// 6985 first. The report has no G.fragile_* trial: fragileObject = 0 is
// carried from earlier hardware evidence, the clean 3000-byte trials of
// testdata/hardware/5.4.3-fips.json, rather than measured on this device.
var Firmware574FIPS = &Firmware{
	version:              [3]byte{5, 7, 4},
	fips:                 true,
	fipsOID:              []byte{0x02, 0x01, 0x08},
	formFactor:           0x84,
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
	defaultManagementAlg: algAES192,
	ed25519:              true,
	fipsApprovedGate:     true,
	logout:               true,
	wrongPINForgets:      true,
	maxCommand:           3072,
	storage:              51193,
	longPIN:              true,
	pinComplexity:        true,
	rsa1024:              featureUnsupported,
	rsa2048:              featureSupported,
	rsa3072:              featureSupported,
	rsa4096:              featureSupported,
	mlkem:                featureUnsupported,
	ecdh:                 featureSupported,
	importKey:            featureSupported,
	moveDelete:           featureSupported,
	setPINRetries:        featureDenied,
	resetPreconditions:   featureSupported,
	oneWayMgmtAuth:       featureSupported,
	attestIssuer:         "Yubico PIV Attestation B 1",
	attestNotBefore:      time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC),
	attestNotAfter:       time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	attestContainerFull:  true,
	attestOmitSigAlgNull: true,
	readConfig: &readConfigProfile{
		paged:        true,
		usbSupported: 0x033d,
		usbEnabled:   0x031c,
		partNumber:   "78CLUFX5000P",
		fipsCapable:  0x001f,
	},
}
