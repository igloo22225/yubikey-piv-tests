package hwtest

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const (
	defaultPIN = "123456"
	defaultPUK = "12345678"

	keyRefPIN = 0x80
	keyRefPUK = 0x81

	swOK                = 0x9000
	swAuthMethodBlocked = 0x6983
	swConditionsNotMet  = 0x6985
	swFileNotFound      = 0x6a82
	swInsNotSupported   = 0x6d00
)

var (
	errObjectNotFound = errors.New("object not found")

	cmdSelectPIV        = []byte{0x00, insSelect, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08}
	cmdSelectOTP        = []byte{0x00, insSelect, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01}
	cmdSelectManagement = []byte{0x00, insSelect, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}

	oidFIPSMode = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 10}
)

type swError uint16

func (sw swError) Error() string {
	return fmt.Sprintf("smart card status %04x", uint16(sw))
}

// transmit sends cmd and reassembles any 0x61xx GET RESPONSE continuations.
func transmit(c smartcard.Conn, cmd []byte) ([]byte, uint16, error) {
	resp, err := c.Transmit(cmd)
	if err != nil {
		return nil, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, fmt.Errorf("hwtest: response of %d bytes", len(resp))
	}
	data := slices.Clip(resp[:len(resp)-2])
	sw := uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1])
	const responseLimit = 65536 // largest ISO 7816 extended Le
	if len(data) > responseLimit {
		return nil, sw, errors.New("hwtest: response exceeds ISO length limit")
	}
	for continuations := 0; sw>>8 == 0x61; continuations++ {
		if continuations >= 512 {
			return nil, sw, errors.New("hwtest: too many GET RESPONSE continuations")
		}
		more, err := c.Transmit([]byte{0x00, insGetResponse, 0x00, 0x00, byte(sw)})
		if err != nil {
			return nil, 0, err
		}
		if len(more) < 2 {
			return nil, 0, fmt.Errorf("hwtest: GET RESPONSE of %d bytes", len(more))
		}
		sw = uint16(more[len(more)-2])<<8 | uint16(more[len(more)-1])
		if len(more) == 2 && sw>>8 == 0x61 {
			return nil, 0, fmt.Errorf("hwtest: empty GET RESPONSE continuation (%04x)", sw)
		}
		if len(more)-2 > responseLimit-len(data) {
			return nil, sw, errors.New("hwtest: chained response exceeds ISO length limit")
		}
		data = append(data, more[:len(more)-2]...)
	}
	return data, sw, nil
}

func selectPIV(c smartcard.Conn) error {
	_, sw, err := transmit(c, cmdSelectPIV)
	if err != nil {
		return err
	}
	if sw != swOK {
		return fmt.Errorf("selecting PIV applet: %w", swError(sw))
	}
	return nil
}

func queryApplet(c smartcard.Conn, selectCmd, cmd []byte) ([]byte, error) {
	if _, sw, err := transmit(c, selectCmd); err != nil {
		return nil, err
	} else if sw != swOK {
		return nil, fmt.Errorf("selecting applet: %w", swError(sw))
	}
	data, sw, err := transmit(c, cmd)
	if err == nil && sw != swOK {
		err = swError(sw)
	}
	if selErr := selectPIV(c); err == nil {
		err = selErr
	}
	return data, err
}

func findTLV(b []byte, tags ...int) ([]byte, bool) {
	for _, want := range tags {
		var found bool
		for len(b) > 0 {
			tag, _, val, rest, ok := readTLV(b)
			if !ok {
				return nil, false
			}
			if tag == want {
				b, found = val, true
				break
			}
			b = rest
		}
		if !found {
			return nil, false
		}
	}
	return b, true
}

// readSerial queries the YubiKey serial number via PIV GET SERIAL, falling back
// to the OTP applet on pre-5.0 firmware and re-selecting PIV afterwards.
func readSerial(c smartcard.Conn) (uint32, error) {
	data, sw, err := transmit(c, []byte{0x00, insGetSerial, 0x00, 0x00, 0x00})
	if err != nil {
		return 0, err
	}
	if sw == swInsNotSupported {
		data, err = queryApplet(c, cmdSelectOTP, []byte{0x00, insOTPStatus, 0x10, 0x00, 0x00})
		if err != nil {
			return 0, fmt.Errorf("reading OTP serial: %w", err)
		}
	} else if sw != swOK {
		return 0, fmt.Errorf("GET SERIAL: %w", swError(sw))
	}
	if len(data) != 4 {
		return 0, fmt.Errorf("unexpected serial response length %d", len(data))
	}
	return binary.BigEndian.Uint32(data), nil
}

// readVersion reads the firmware version via PIV GET VERSION. For pre-release
// firmware that reports 0.0.1, it reads the version qualifier (tag 0x19 -> tag
// 0x01) from management device info page 1 and re-selects PIV.
func readVersion(c smartcard.Conn) (smartcard.Version, error) {
	v, _, err := readQualifiedVersion(c)
	return v, err
}

func readQualifiedVersion(c smartcard.Conn) (smartcard.Version, []byte, error) {
	data, sw, err := transmit(c, []byte{0x00, insGetVersion, 0x00, 0x00, 0x00})
	if err != nil {
		return smartcard.Version{}, nil, err
	}
	if sw != swOK {
		return smartcard.Version{}, nil, fmt.Errorf("GET VERSION: %w", swError(sw))
	}
	if len(data) != 3 {
		return smartcard.Version{}, nil, fmt.Errorf("unexpected GET VERSION response length %d", len(data))
	}
	v := smartcard.Version{Major: int(data[0]), Minor: int(data[1]), Patch: int(data[2])}
	if v != (smartcard.Version{Patch: 1}) {
		return v, nil, nil
	}

	info, err := queryApplet(c, cmdSelectManagement, []byte{0x00, insReadConfig, 0x01, 0x00, 0x00})
	if err != nil {
		return smartcard.Version{}, nil, fmt.Errorf("reading device info page 1: %w", err)
	}
	if len(info) == 0 || int(info[0]) > len(info)-1 {
		return smartcard.Version{}, nil, errors.New("invalid device info page 1")
	}
	qualifier, _ := findTLV(info[1:1+int(info[0])], 0x19)
	vb, ok := findTLV(qualifier, 0x01)
	if !ok || len(vb) != 3 {
		return smartcard.Version{}, nil, errors.New("version qualifier not found in device info")
	}
	return smartcard.Version{Major: int(vb[0]), Minor: int(vb[1]), Patch: int(vb[2])}, qualifier, nil
}

// getObject reads a 3-byte PIV data object and strips its outer 0x53 TLV.
func getObject(c smartcard.Conn, id uint32) ([]byte, error) {
	cmd := []byte{
		0x00, insGetData, 0x3f, 0xff, 0x05,
		0x5c, 0x03, byte(id >> 16), byte(id >> 8), byte(id),
	}
	data, sw, err := transmit(c, cmd)
	if err != nil {
		return nil, err
	}
	if sw == swFileNotFound {
		return nil, errObjectNotFound
	}
	if sw != swOK {
		return nil, fmt.Errorf("GET DATA %06x: %w", id, swError(sw))
	}
	tag, _, val, rest, ok := readTLV(data)
	if !ok || tag != 0x53 || len(rest) != 0 {
		return nil, fmt.Errorf("GET DATA %06x: invalid 0x53 wrapper", id)
	}
	return val, nil
}

// isFIPSConn checks for the Yubico FIPS mode extension in the PIV attestation
// certificate (object 0x5fff01).
func isFIPSConn(c smartcard.Conn) (bool, error) {
	obj, err := getObject(c, 0x5fff01)
	if errors.Is(err, errObjectNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	tag, _, der, _, ok := readTLV(obj)
	if !ok || tag != 0x70 {
		return false, errors.New("invalid attestation certificate object")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidFIPSMode) {
			return true, nil
		}
	}
	return false, nil
}

func pad8(s string) ([8]byte, error) {
	if len(s) > 8 {
		return [8]byte{}, fmt.Errorf("value length %d exceeds 8 bytes", len(s))
	}
	var out [8]byte
	for i := range out {
		out[i] = 0xff
	}
	copy(out[:], s)
	return out, nil
}

func changeRef(c smartcard.Conn, ref byte, oldVal, newVal string) error {
	oldP, err := pad8(oldVal)
	if err != nil {
		return err
	}
	newP, err := pad8(newVal)
	if err != nil {
		return err
	}
	cmd := make([]byte, 0, 5+16)
	cmd = append(cmd, 0x00, insChangeReference, 0x00, ref, 0x10)
	cmd = append(cmd, oldP[:]...)
	cmd = append(cmd, newP[:]...)
	_, sw, err := transmit(c, cmd)
	if err != nil {
		return err
	}
	if sw != swOK {
		return fmt.Errorf("CHANGE REFERENCE DATA %#02x: %w", ref, swError(sw))
	}
	return nil
}

// resetPIV blocks the PIN and PUK and sends PIV RESET.
func resetPIV(c smartcard.Conn) error {
	if err := blockCredential(c, insVerify, keyRefPIN); err != nil {
		return err
	}
	if err := blockCredential(c, insChangeReference, keyRefPUK); err != nil {
		return err
	}
	_, sw, err := transmit(c, []byte{0x00, insReset, 0x00, 0x00, 0x00})
	if err != nil {
		return err
	}
	if sw != swOK {
		return fmt.Errorf("RESET: %w", swError(sw))
	}
	return nil
}

// blockCredential exhausts retries for PIN (VERIFY) or PUK (CHANGE REFERENCE
// DATA) until the card reports 6983 or 63c0.
func blockCredential(c smartcard.Conn, ins, ref byte) error {
	candidates := [2][8]byte{
		{'0', '1', '0', '2', '0', '3', '0', '4'},
		{'1', '0', '2', '0', '3', '0', '4', '0'},
	}
	var buf [21]byte
	buf[1], buf[3] = ins, ref
	var cmd []byte
	if ins == insVerify {
		buf[4] = 0x08
		cmd = buf[:13]
	} else {
		buf[4] = 0x10
		copy(buf[13:21], "23456789")
		cmd = buf[:21]
	}

	idx := 0
	for range 260 {
		copy(buf[5:13], candidates[idx][:])
		_, sw, err := transmit(c, cmd)
		if err != nil {
			return err
		}
		switch {
		case sw == swAuthMethodBlocked || sw == 0x63c0:
			return nil
		case sw == swOK || sw == swConditionsNotMet:
			// Current candidate matched (verified, changed to "23456789", or
			// rejected for new-value policy); switch to the other candidate.
			idx ^= 1
		case sw&0xfff0 == 0x63c0:
			// Wrong credential, retries remaining; keep going.
		default:
			return fmt.Errorf("blocking credential %#02x: %w", ref, swError(sw))
		}
	}
	return fmt.Errorf("blocking credential %#02x: exceeded retry limit", ref)
}

// UnlockOnConnect wraps b so that every new connection selects the PIV applet
// and reads the card's serial number (falling back to OTP on pre-5.0 firmware),
// unlocking hwtest's per-connection write guard for callers that do not query
// the serial number themselves.
func UnlockOnConnect(b smartcard.Backend) smartcard.Backend {
	return &unlockBackend{Backend: b}
}

type unlockBackend struct {
	smartcard.Backend
}

func (u *unlockBackend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := u.Backend.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	if err := selectPIV(c); err != nil {
		_ = c.Close(smartcard.LeaveCard)
		return nil, err
	}
	if _, err := readSerial(c); err != nil {
		_ = c.Close(smartcard.LeaveCard)
		return nil, err
	}
	return c, nil
}
