package hwtest

import (
	"encoding/binary"
	"fmt"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// ReadProfile reads the firmware and factory attestation FIPS indicator from
// a connection with PIV selected. Unknown prerelease qualifiers remain distinct
// from the corresponding GA release in collection reports.
func ReadProfile(c smartcard.Conn) (firmware string, fips bool, err error) {
	v, qualifier, err := readQualifiedVersion(c)
	if err != nil {
		return "", false, err
	}
	firmware = v.String()
	if qualifier != nil {
		suffix, err := qualifierSuffix(qualifier)
		if err != nil {
			return "", false, err
		}
		firmware += suffix
	}
	fips, err = isFIPSConn(c)
	return firmware, fips, err
}

// qualifierSuffix formats a device-info version qualifier (version 0x01,
// release type 0x02, iteration 0x03) in one strict pass. Malformed encodings,
// trailing bytes, and repeated fields are errors; only a well-formed qualifier
// with an unrecognized release type falls back to its raw hex.
func qualifierSuffix(q []byte) (string, error) {
	const releaseBeta = 1
	var (
		seen            [4]bool
		kind, iteration []byte
	)
	for b := q; len(b) > 0; {
		tag, _, val, rest, ok := readTLV(b)
		if !ok {
			return "", fmt.Errorf("malformed version qualifier %x", q)
		}
		if tag >= 0x01 && tag <= 0x03 {
			if seen[tag] {
				return "", fmt.Errorf("duplicate tag %02x in version qualifier %x", tag, q)
			}
			seen[tag] = true
		}
		switch tag {
		case 0x02:
			kind = val
		case 0x03:
			iteration = val
		}
		b = rest
	}
	if len(kind) != 1 || len(iteration) != 4 {
		return "", fmt.Errorf("malformed release type or iteration in version qualifier %x", q)
	}
	if kind[0] == releaseBeta {
		return fmt.Sprintf("-beta.%d", binary.BigEndian.Uint32(iteration)), nil
	}
	return fmt.Sprintf("-qualifier.%x", q), nil
}
