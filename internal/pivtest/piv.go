package pivtest

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const (
	InsReadConfig, InsVerify, InsChangeReference, InsResetRetry byte = 0x1d, 0x20, 0x24, 0x2c
	InsGenerate, InsAuthenticate, InsSelect, InsGetResponse     byte = 0x47, 0x87, 0xa4, 0xc0
	InsGetData, InsPutData, InsMoveDelete, InsGetMetadata       byte = 0xcb, 0xdb, 0xf6, 0xf7
	InsGetSerial, InsAttest, InsSetPINRetries, InsReset         byte = 0xf8, 0xf9, 0xfa, 0xfb
	InsGetVersion, InsImportKey, InsSetManagement               byte = 0xfd, 0xfe, 0xff

	Alg3DES, AlgAES128, AlgAES192, AlgAES256       byte = 0x03, 0x08, 0x0a, 0x0c
	AlgRSA1024, AlgRSA2048, AlgRSA3072, AlgRSA4096 byte = 0x06, 0x07, 0x05, 0x16
	AlgECCP256, AlgECCP384, AlgEd25519, AlgX25519  byte = 0x11, 0x14, 0xe0, 0xe1
	AlgMLDSA44, AlgMLDSA65, AlgMLDSA87             byte = 0xe2, 0xe3, 0xe4
	AlgMLKEM768, AlgMLKEM1024                      byte = 0xe6, 0xe7

	SlotAuthentication, SlotSignature, SlotKeyManagement, SlotCardAuthentication byte = 0x9a, 0x9c, 0x9d, 0x9e
	KeyPIN, KeyPUK, KeyManagement                                                byte = 0x80, 0x81, 0x9b
	PINPolicyNever, PINPolicyOnce, PINPolicyAlways                               byte = 0x01, 0x02, 0x03
	TouchPolicyNever, TouchPolicyAlways, TouchPolicyCached                       byte = 0x01, 0x02, 0x03
	OriginGenerated, OriginImported                                              byte = 0x01, 0x02

	ObjPrintedInfo, ObjIrisImages, ObjPivmanData uint32 = 0x5fc109, 0x5fc121, 0x5fff00

	SWOK, SWSecurityStatus, SWAuthMethodBlocked, SWConditionsNotMet                 uint16 = 0x9000, 0x6982, 0x6983, 0x6985
	SWWrongLength, SWIncorrectData, SWFunctionNotSupported, SWFileNotFound          uint16 = 0x6700, 0x6a80, 0x6a81, 0x6a82
	SWNotEnoughMemory, SWReferenceDataMissing, SWWrongParameters, SWInsNotSupported uint16 = 0x6a84, 0x6a88, 0x6b00, 0x6d00

	DefaultPIN, DefaultPUK = "123456", "12345678"
)

var (
	AIDPIV         = []byte{0xa0, 0x00, 0x00, 0x03, 0x08}
	AIDOTP         = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01}
	AIDManagement  = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
	AIDOATH        = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01}
	AIDHSMAUTH     = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x07, 0x01}
	AIDFIDO        = []byte{0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01}
	AIDOpenPGP     = []byte{0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
	DefaultMgmtKey = bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)

	ErrNotFound    = errors.New("not found")
	ErrNotSelected = errors.New("PIV applet not selected")
	ErrInvalidCert = errors.New("invalid certificate")

	oidKeyPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}
	mgmtKeyLens  = map[byte]int{AlgAES128: 16, Alg3DES: 24, AlgAES192: 24, AlgAES256: 32}
	rsaBits      = map[byte]int{AlgRSA1024: 1024, AlgRSA2048: 2048, AlgRSA3072: 3072, AlgRSA4096: 4096}
	slotObjects  = map[byte]uint32{
		SlotAuthentication: 0x5fc105, SlotSignature: 0x5fc10a,
		SlotKeyManagement: 0x5fc10b, SlotCardAuthentication: 0x5fc101,
	}
)

type SWError uint16

func (e SWError) Error() string { return fmt.Sprintf("status word %04x", uint16(e)) }

type AuthError struct{ Retries int }

func (e AuthError) Error() string {
	return fmt.Sprintf("verification failed (%d retries remaining)", e.Retries)
}

func SlotObjectID(slot byte) uint32 {
	if id, ok := slotObjects[slot]; ok {
		return id
	}
	if slot >= 0x82 && slot <= 0x95 {
		return 0x5fc10d + uint32(slot-0x82)
	}
	panic(fmt.Sprintf("unknown PIV slot %#02x", slot))
}

// Conn wraps a smartcard.Conn with minimal raw-APDU PIV test helpers.
//
// Methods taking a mgmtKey authenticate with it first unless it is nil, which
// relies on the management key authentication already held by the session.
type Conn struct {
	conn                 smartcard.Conn
	inTx, closed, hasVer bool
	cachedVer            smartcard.Version
}

func New(c smartcard.Conn) *Conn    { return &Conn{conn: c} }
func (c *Conn) Raw() smartcard.Conn { return c.conn }

func Open(b smartcard.Backend, reader string, mode smartcard.ShareMode, begin bool) (*Conn, error) {
	raw, err := b.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	c := New(raw)
	if begin {
		err = c.Begin()
	}
	if err == nil {
		err = c.SelectPIV()
	}
	if err != nil {
		_ = c.Close(smartcard.LeaveCard)
		return nil, err
	}
	return c, nil
}

func (c *Conn) Begin() error {
	if c.inTx {
		return errors.New("transaction already active")
	}
	err := c.conn.Begin()
	c.inTx = err == nil
	return err
}

func (c *Conn) End() error {
	if !c.inTx {
		return errors.New("no active transaction")
	}
	err := c.conn.End()
	if err == nil {
		c.inTx = false
	}
	return err
}

func (c *Conn) Close(d smartcard.Disposition) error {
	if c.closed {
		return nil
	}
	c.closed = true
	if c.inTx {
		_ = c.conn.End()
		c.inTx = false
	}
	return c.conn.Close(d)
}

// RawTransmit sends cmd as a single literal APDU and splits off the status
// word, without command chaining or GET RESPONSE continuations, so callers can
// exercise exact framing: extended lengths, short Le truncation, and 61xx.
func (c *Conn) RawTransmit(cmd []byte) ([]byte, uint16, error) {
	resp, err := c.conn.Transmit(cmd)
	if err != nil {
		return nil, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, fmt.Errorf("short response (%d bytes)", len(resp))
	}
	return slices.Clip(resp[:len(resp)-2]), binary.BigEndian.Uint16(resp[len(resp)-2:]), nil
}

// Transmit sends a command APDU, chaining >255B extended-APDU payloads with
// CLA|=0x10 and reassembling 61xx GET RESPONSE continuations.
func (c *Conn) Transmit(cmd []byte) ([]byte, uint16, error) {
	if len(cmd) >= 7 && cmd[4] == 0x00 {
		if lc := int(cmd[5])<<8 | int(cmd[6]); lc > 0xff && (len(cmd) == 7+lc || len(cmd) == 9+lc) {
			return c.sendChained(cmd[0], cmd[1], cmd[2], cmd[3], cmd[7:7+lc])
		}
	}
	out, sw, err := c.RawTransmit(cmd)
	for err == nil && sw>>8 == 0x61 {
		var more []byte
		more, sw, err = c.RawTransmit([]byte{0x00, InsGetResponse, 0x00, 0x00, byte(sw)})
		if err == nil && len(more) == 0 && sw>>8 == 0x61 {
			return nil, 0, fmt.Errorf("empty GET RESPONSE continuation (%04x)", sw)
		}
		out = append(out, more...)
	}
	return out, sw, err
}

func (c *Conn) sendChained(cla, ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	if len(data) == 0 {
		return c.Transmit([]byte{cla, ins, p1, p2, 0x00})
	}
	var buf [5 + 0xff]byte
	for len(data) > 0xff {
		buf[0], buf[1], buf[2], buf[3], buf[4] = cla|0x10, ins, p1, p2, 0xff
		copy(buf[5:], data[:0xff])
		if out, sw, err := c.RawTransmit(buf[:]); err != nil || sw != SWOK {
			return out, sw, err
		}
		data = data[0xff:]
	}
	buf[0], buf[1], buf[2], buf[3], buf[4] = cla, ins, p1, p2, byte(len(data))
	copy(buf[5:], data)
	return c.Transmit(buf[:5+len(data)])
}

func (c *Conn) send(ins, p1, p2 byte, data []byte) ([]byte, uint16, error) {
	return c.sendChained(0x00, ins, p1, p2, data)
}

func (c *Conn) sendSW(ins, p1, p2 byte, data []byte, notFound uint16) ([]byte, error) {
	resp, sw, err := c.send(ins, p1, p2, data)
	if err == nil && sw != SWOK {
		if notFound != 0 && sw == notFound {
			return nil, ErrNotFound
		}
		return nil, SWError(sw)
	}
	return resp, err
}

func (c *Conn) SelectApplet(aid []byte) ([]byte, uint16, error) {
	return c.send(InsSelect, 0x04, 0x00, aid)
}
func (c *Conn) SelectPIV() error { _, err := c.sendSW(InsSelect, 0x04, 0x00, AIDPIV, 0); return err }
func (c *Conn) Ping() error      { _, err := c.sendSW(InsGetVersion, 0x00, 0x00, nil, 0); return err }

// SelectManagement selects the Management applet and returns its version
// string. Callers must reselect PIV before sending further PIV commands.
func (c *Conn) SelectManagement() ([]byte, error) {
	return c.sendSW(InsSelect, 0x04, 0x00, AIDManagement, 0)
}

// ReadConfig reads device info page from the selected Management applet and
// returns the raw page and status word.
func (c *Conn) ReadConfig(page byte) ([]byte, uint16, error) {
	return c.send(InsReadConfig, page, 0x00, nil)
}

func (c *Conn) queryApplet(aid []byte, ins, p1 byte) ([]byte, error) {
	if _, err := c.sendSW(InsSelect, 0x04, 0x00, aid, 0); err != nil {
		return nil, err
	}
	data, err := c.sendSW(ins, p1, 0x00, nil, 0)
	if selErr := c.SelectPIV(); err == nil {
		err = selErr
	}
	return data, err
}

func (c *Conn) Version() (smartcard.Version, error) {
	if c.hasVer {
		return c.cachedVer, nil
	}
	data, err := c.sendSW(InsGetVersion, 0x00, 0x00, nil, 0)
	if err != nil {
		return smartcard.Version{}, err
	}
	if len(data) != 3 {
		return smartcard.Version{}, fmt.Errorf("GET VERSION returned %d bytes", len(data))
	}
	v := smartcard.Version{Major: int(data[0]), Minor: int(data[1]), Patch: int(data[2])}
	if v == (smartcard.Version{Patch: 1}) {
		page, err := c.queryApplet(AIDManagement, InsReadConfig, 0x01)
		if err != nil {
			return smartcard.Version{}, err
		}
		if len(page) < 1 || int(page[0]) != len(page)-1 {
			return smartcard.Version{}, fmt.Errorf("invalid device info page %x", page)
		}
		vb, err := tlvPath(page[1:], 0x19, 0x01)
		if err != nil || len(vb) != 3 {
			return smartcard.Version{}, fmt.Errorf("invalid version qualifier: %v", err)
		}
		v = smartcard.Version{Major: int(vb[0]), Minor: int(vb[1]), Patch: int(vb[2])}
	}
	c.cachedVer, c.hasVer = v, true
	return v, nil
}

func (c *Conn) Serial() (uint32, error) {
	data, sw, err := c.send(InsGetSerial, 0x00, 0x00, nil)
	if err == nil && sw == SWInsNotSupported {
		data, err = c.queryApplet(AIDOTP, 0x01, 0x10)
	} else if err == nil && sw != SWOK {
		err = SWError(sw)
	}
	if err != nil {
		return 0, err
	}
	if len(data) != 4 {
		return 0, fmt.Errorf("GET SERIAL returned %d bytes", len(data))
	}
	return binary.BigEndian.Uint32(data), nil
}

func (c *Conn) PINStatus() (verified bool, retries int, err error) {
	_, sw, err := c.send(InsVerify, 0x00, KeyPIN, nil)
	if err != nil {
		return false, 0, err
	}
	switch {
	case sw == SWOK:
		return true, 0, nil
	case sw == SWAuthMethodBlocked:
		return false, 0, nil
	case sw&0xfff0 == 0x63c0:
		return false, int(sw & 0x0f), nil
	case sw == SWInsNotSupported, sw == SWWrongParameters:
		return false, 0, ErrNotSelected
	default:
		return false, 0, SWError(sw)
	}
}

func (c *Conn) Retries() (int, error) {
	if verified, retries, err := c.PINStatus(); err == nil && verified {
		return 0, SWError(SWOK)
	} else {
		return retries, err
	}
}

func (c *Conn) sendAuth(ins, ref byte, vals ...string) error {
	data := bytes.Repeat([]byte{0xff}, 8*len(vals))
	for i, s := range vals {
		if len(s) > 8 {
			return fmt.Errorf("PIN/PUK length %d > 8", len(s))
		}
		copy(data[8*i:], s)
	}
	_, sw, err := c.send(ins, 0x00, ref, data)
	switch {
	case err != nil || sw == SWOK:
		return err
	case sw == SWAuthMethodBlocked:
		return AuthError{Retries: 0}
	case sw&0xfff0 == 0x63c0:
		return AuthError{Retries: int(sw & 0x0f)}
	default:
		return SWError(sw)
	}
}

func (c *Conn) VerifyPIN(pin string) error { return c.sendAuth(InsVerify, KeyPIN, pin) }
func (c *Conn) ChangePIN(oldPIN, newPIN string) error {
	return c.sendAuth(InsChangeReference, KeyPIN, oldPIN, newPIN)
}
func (c *Conn) ChangePUK(oldPUK, newPUK string) error {
	return c.sendAuth(InsChangeReference, KeyPUK, oldPUK, newPUK)
}
func (c *Conn) UnblockPIN(puk, newPIN string) error {
	return c.sendAuth(InsResetRetry, KeyPIN, puk, newPIN)
}

func (c *Conn) Reset() error {
	block := func(try func(string) error) error {
		wrong := "01010101"
		for range 260 {
			err := try(wrong)
			if err == nil || errors.Is(err, SWError(SWConditionsNotMet)) {
				wrong = "02020202"
				continue
			}
			var ae AuthError
			if !errors.As(err, &ae) {
				return err
			}
			if ae.Retries == 0 {
				return nil
			}
		}
		return errors.New("exceeded retry limit while blocking")
	}
	if err := block(c.VerifyPIN); err != nil {
		return err
	}
	if err := block(func(s string) error { return c.ChangePUK(s, "23456789") }); err != nil {
		return err
	}
	_, err := c.sendSW(InsReset, 0x00, 0x00, nil, 0)
	return err
}

func (c *Conn) getMetadata(ref byte) ([]TLV, error) {
	resp, sw, err := c.send(InsGetMetadata, 0x00, ref, nil)
	if err != nil {
		return nil, err
	}
	switch sw {
	case SWOK:
		return ParseTLVs(resp)
	case SWInsNotSupported, SWFunctionNotSupported:
		return nil, errors.ErrUnsupported
	case SWReferenceDataMissing:
		return nil, ErrNotFound
	default:
		return nil, SWError(sw)
	}
}

func (c *Conn) mgmtKeyAlg() (byte, bool, error) {
	tlvs, err := c.getMetadata(KeyManagement)
	if errors.Is(err, errors.ErrUnsupported) {
		return Alg3DES, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if v, ok := findTLV(tlvs, 0x01); ok && len(v) == 1 {
		return v[0], true, nil
	}
	return 0, false, errors.New("algorithm missing in management metadata")
}

func (c *Conn) MgmtKeyAlg() (byte, error) { alg, _, err := c.mgmtKeyAlg(); return alg, err }

func mgmtCipher(alg byte, key []byte) (cipher.Block, error) {
	if want := mgmtKeyLens[alg]; want == 0 || len(key) != want {
		return nil, fmt.Errorf("management key length %d incompatible with alg %#02x", len(key), alg)
	}
	if alg == Alg3DES {
		return des.NewTripleDESCipher(key)
	}
	return aes.NewCipher(key)
}

func (c *Conn) authMgmtAlg(alg byte, key []byte) error {
	block, err := mgmtCipher(alg, key)
	if err != nil {
		return err
	}
	n := block.BlockSize()
	resp, err := c.sendSW(InsAuthenticate, alg, KeyManagement, EncodeTLV(0x7c, EncodeTLV(0x80, nil)), 0)
	if err != nil {
		return err
	}
	encW, err := tlvPath(resp, 0x7c, 0x80)
	if err != nil || len(encW) != n {
		return fmt.Errorf("invalid witness: %v", err)
	}
	buf := make([]byte, 3*n)
	witness, challenge, wantResp := buf[:n], buf[n:2*n], buf[2*n:]
	block.Decrypt(witness, encW)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	step2 := EncodeTLV(0x7c, append(EncodeTLV(0x80, witness), EncodeTLV(0x81, challenge)...))
	if resp, err = c.sendSW(InsAuthenticate, alg, KeyManagement, step2, 0); err != nil {
		return err
	}
	encResp, err := tlvPath(resp, 0x7c, 0x82)
	if err != nil || len(encResp) != n {
		return fmt.Errorf("invalid card response: %v", err)
	}
	block.Encrypt(wantResp, challenge)
	if !bytes.Equal(encResp, wantResp) {
		return errors.New("card failed mutual management key authentication")
	}
	return nil
}

func (c *Conn) AuthMgmt(key []byte) error {
	alg, _, err := c.mgmtKeyAlg()
	if err != nil {
		return err
	}
	return c.authMgmtAlg(alg, key)
}

func (c *Conn) authMgmtIfSet(key []byte) error {
	if key == nil {
		return nil
	}
	return c.AuthMgmt(key)
}

// AuthMgmtOneWay authenticates to the card with the management key using the
// one-way flow: 7C{81 00} returns a challenge, and 7C{82 <encrypted challenge>}
// must succeed with an empty response. The card does not prove the key.
func (c *Conn) AuthMgmtOneWay(alg byte, key []byte) error {
	block, err := mgmtCipher(alg, key)
	if err != nil {
		return err
	}
	resp, err := c.sendSW(InsAuthenticate, alg, KeyManagement, EncodeTLV(0x7c, EncodeTLV(0x81, nil)), 0)
	if err != nil {
		return err
	}
	challenge, err := tlvPath(resp, 0x7c, 0x81)
	if err != nil || len(challenge) != block.BlockSize() {
		return fmt.Errorf("invalid challenge: %v", err)
	}
	enc := make([]byte, len(challenge))
	block.Encrypt(enc, challenge)
	resp, err = c.sendSW(InsAuthenticate, alg, KeyManagement, EncodeTLV(0x7c, EncodeTLV(0x82, enc)), 0)
	if err == nil && len(resp) != 0 {
		return fmt.Errorf("unexpected one-way authentication response %x", resp)
	}
	return err
}

func (c *Conn) SetMgmtKey(oldKey, newKey []byte) error {
	curAlg, fromMeta, err := c.mgmtKeyAlg()
	if err != nil {
		return err
	}
	var algs []byte
	switch len(newKey) {
	case 16:
		algs = []byte{AlgAES128}
	case 24:
		algs = []byte{Alg3DES}
		if fromMeta {
			algs = []byte{AlgAES192, Alg3DES}
		}
	case 32:
		algs = []byte{AlgAES256}
	default:
		return fmt.Errorf("invalid management key length %d", len(newKey))
	}
	if err := c.authMgmtAlg(curAlg, oldKey); err != nil {
		return err
	}
	var lastSW uint16
	for _, alg := range algs {
		_, sw, err := c.send(InsSetManagement, 0xff, 0xff, append([]byte{alg, KeyManagement, byte(len(newKey))}, newKey...))
		if err != nil || sw == SWOK {
			return err
		}
		if sw != SWIncorrectData {
			return SWError(sw)
		}
		lastSW = sw
	}
	return SWError(lastSW)
}

// SetPINRetries sets the PIN and PUK retry limits, which also resets both to
// their factory defaults. It verifies pin first unless it is empty.
func (c *Conn) SetPINRetries(mgmtKey []byte, pin string, pinRetries, pukRetries byte) error {
	if err := c.authMgmtIfSet(mgmtKey); err != nil {
		return err
	}
	if pin != "" {
		if err := c.VerifyPIN(pin); err != nil {
			return err
		}
	}
	_, err := c.sendSW(InsSetPINRetries, pinRetries, pukRetries, nil, 0)
	return err
}

func ParseMLDSAPublicKey(alg byte, raw []byte) (crypto.PublicKey, error) {
	switch alg {
	case AlgMLDSA44:
		return mldsa.NewPublicKey(mldsa.MLDSA44(), raw)
	case AlgMLDSA65:
		return mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	case AlgMLDSA87:
		return mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	default:
		return nil, fmt.Errorf("unknown ML-DSA algorithm %#02x", alg)
	}
}

func VerifyMLDSA(pub crypto.PublicKey, msg, sig []byte, ctx string) error {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("unexpected ML-DSA public key type %T", pub)
	}
	var opts *mldsa.Options
	if ctx != "" {
		opts = &mldsa.Options{Context: ctx}
	}
	return mldsa.Verify(k, msg, sig, opts)
}

func MLDSAPublicKeysEqual(a, b crypto.PublicKey) bool {
	ka, ok := a.(*mldsa.PublicKey)
	return ok && ka.Equal(b)
}

func parsePublicKey(alg byte, tlvs []TLV) (crypto.PublicKey, error) {
	if bits := rsaBits[alg]; bits != 0 {
		return parseRSAPublicKey(bits, tlvs)
	}
	if alg == AlgMLDSA44 || alg == AlgMLDSA65 || alg == AlgMLDSA87 {
		if raw, ok := findTLV(tlvs, 0x87); ok {
			return ParseMLDSAPublicKey(alg, raw)
		}
		return nil, errors.New("missing ML-DSA public key tag 0x87")
	}
	raw, ok := findTLV(tlvs, 0x86)
	if !ok {
		return nil, fmt.Errorf("missing public key tag 0x86 for alg %#02x", alg)
	}
	switch alg {
	case AlgECCP256, AlgECCP384:
		curve, ecdhCurve := elliptic.P256(), ecdh.P256()
		if alg == AlgECCP384 {
			curve, ecdhCurve = elliptic.P384(), ecdh.P384()
		}
		if _, err := ecdhCurve.NewPublicKey(raw); err != nil {
			return nil, err
		}
		sz := (len(raw) - 1) / 2
		return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(raw[1 : 1+sz]), Y: new(big.Int).SetBytes(raw[1+sz:])}, nil
	case AlgEd25519:
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key (%d bytes)", len(raw))
		}
		return ed25519.PublicKey(bytes.Clone(raw)), nil
	case AlgX25519:
		return ecdh.X25519().NewPublicKey(raw)
	default:
		return nil, fmt.Errorf("unsupported public key algorithm %#02x", alg)
	}
}

// parseRSAPublicKey parses the 81 modulus and 82 public exponent of an RSA key
// whose modulus must be exactly bits long.
func parseRSAPublicKey(bits int, tlvs []TLV) (crypto.PublicKey, error) {
	n, okN := findTLV(tlvs, 0x81)
	e, okE := findTLV(tlvs, 0x82)
	if !okN || !okE {
		return nil, errors.New("missing RSA public key tags 0x81/0x82")
	}
	if len(e) == 0 || len(e) > 4 {
		return nil, fmt.Errorf("invalid RSA public exponent %x", e)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
	if pub.N.BitLen() != bits {
		return nil, fmt.Errorf("RSA modulus is %d bits, want %d", pub.N.BitLen(), bits)
	}
	for _, b := range e {
		pub.E = pub.E<<8 | int(b)
	}
	return pub, nil
}

// appendPolicies appends the PIN and touch policy TLVs to b, omitting zero
// policies so the card applies the slot defaults.
func appendPolicies(b []byte, pinPolicy, touchPolicy byte) []byte {
	if pinPolicy != 0 {
		b = append(b, EncodeTLV(0xaa, []byte{pinPolicy})...)
	}
	if touchPolicy != 0 {
		b = append(b, EncodeTLV(0xab, []byte{touchPolicy})...)
	}
	return b
}

func (c *Conn) GenerateKey(mgmtKey []byte, slot, alg, pinPolicy, touchPolicy byte) (crypto.PublicKey, error) {
	if err := c.authMgmtIfSet(mgmtKey); err != nil {
		return nil, err
	}
	body := appendPolicies(EncodeTLV(0x80, []byte{alg}), pinPolicy, touchPolicy)
	resp, err := c.sendSW(InsGenerate, 0x00, slot, EncodeTLV(0xac, body), 0)
	if err != nil {
		return nil, err
	}
	inner, err := tlvPath(resp, 0x7f49)
	if err != nil {
		return nil, fmt.Errorf("malformed GENERATE response: %v", err)
	}
	tlvs, err := ParseTLVs(inner)
	if err != nil {
		return nil, err
	}
	return parsePublicKey(alg, tlvs)
}

// ImportECKey imports the private scalar into slot as a P-256 or P-384 key.
// Zero policies are omitted so the card applies the slot defaults.
func (c *Conn) ImportECKey(mgmtKey []byte, slot, alg byte, scalar []byte, pinPolicy, touchPolicy byte) error {
	if err := c.authMgmtIfSet(mgmtKey); err != nil {
		return err
	}
	body := appendPolicies(EncodeTLV(0x06, scalar), pinPolicy, touchPolicy)
	_, err := c.sendSW(InsImportKey, alg, slot, body, 0)
	return err
}

// MoveKey moves the key in slot src to slot dst.
func (c *Conn) MoveKey(mgmtKey []byte, dst, src byte) error {
	if err := c.authMgmtIfSet(mgmtKey); err != nil {
		return err
	}
	_, err := c.sendSW(InsMoveDelete, dst, src, nil, 0)
	return err
}

// DeleteKey deletes the key in slot by moving it to destination 0xff.
func (c *Conn) DeleteKey(mgmtKey []byte, slot byte) error { return c.MoveKey(mgmtKey, 0xff, slot) }

// generalAuth sends GENERAL AUTHENTICATE 7C{82 00, req} for the key in slot
// and returns the value of the 82 response tag.
func (c *Conn) generalAuth(slot, alg byte, req []byte) ([]byte, error) {
	resp, err := c.sendSW(InsAuthenticate, alg, slot, EncodeTLV(0x7c, append(EncodeTLV(0x82, nil), req...)), 0)
	if err != nil {
		return nil, err
	}
	out, err := tlvPath(resp, 0x7c, 0x82)
	if err != nil {
		return nil, fmt.Errorf("malformed GENERAL AUTHENTICATE response: %v", err)
	}
	return bytes.Clone(out), nil
}

// Sign signs msg (pre-hashed digest for ECDSA, raw message for Ed25519/ML-DSA)
// with optional ML-DSA context ctx. If pub is non-nil, verifies the signature.
// RSA keys sign with [Conn.RawRSAAuth].
func (c *Conn) Sign(slot, alg byte, pub crypto.PublicKey, msg []byte, ctx string) ([]byte, error) {
	var req []byte
	if ctx != "" {
		req = EncodeTLV(0x87, []byte(ctx))
	}
	sig, err := c.generalAuth(slot, alg, append(req, EncodeTLV(0x81, msg)...))
	if err != nil {
		return nil, err
	}
	switch k := pub.(type) {
	case nil:
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, msg, sig) {
			return nil, errors.New("ECDSA signature verification failed")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return nil, errors.New("Ed25519 signature verification failed")
		}
	default:
		if alg != AlgMLDSA44 && alg != AlgMLDSA65 && alg != AlgMLDSA87 {
			return nil, fmt.Errorf("unsupported public key type %T", pub)
		}
		if err := VerifyMLDSA(pub, msg, sig, ctx); err != nil {
			return nil, err
		}
	}
	return sig, nil
}

// RawRSAAuth applies the raw RSA private key operation of slot to padded, a
// block of exactly the modulus size, and returns the resulting block.
func (c *Conn) RawRSAAuth(slot, alg byte, padded []byte) ([]byte, error) {
	return c.generalAuth(slot, alg, EncodeTLV(0x81, padded))
}

// ECDH performs key agreement between the key in slot and peerPub, an
// uncompressed NIST point or an X25519 u-coordinate, and returns the shared
// secret.
func (c *Conn) ECDH(slot, alg byte, peerPub []byte) ([]byte, error) {
	return c.generalAuth(slot, alg, EncodeTLV(0x85, peerPub))
}

type KeyMeta struct {
	Alg                    byte
	Pub                    crypto.PublicKey
	PINPolicy, TouchPolicy byte
	Origin                 byte // OriginGenerated or OriginImported
}

func (c *Conn) KeyMetadata(slot byte) (KeyMeta, error) {
	tlvs, err := c.getMetadata(slot)
	if err != nil {
		return KeyMeta{}, err
	}
	var m KeyMeta
	if v, ok := findTLV(tlvs, 0x01); ok && len(v) == 1 {
		m.Alg = v[0]
	}
	if v, ok := findTLV(tlvs, 0x02); ok && len(v) == 2 {
		m.PINPolicy, m.TouchPolicy = v[0], v[1]
	}
	if v, ok := findTLV(tlvs, 0x03); ok && len(v) == 1 {
		m.Origin = v[0]
	}
	if v, ok := findTLV(tlvs, 0x04); ok {
		pubTLVs, err := ParseTLVs(v)
		if err != nil {
			return KeyMeta{}, err
		}
		if m.Pub, err = parsePublicKey(m.Alg, pubTLVs); err != nil {
			return KeyMeta{}, err
		}
	}
	return m, nil
}

type PINMeta struct {
	Default               bool
	MaxRetries, Remaining int
}

func (c *Conn) PINMetadata(ref byte) (PINMeta, error) {
	tlvs, err := c.getMetadata(ref)
	if err != nil {
		return PINMeta{}, err
	}
	var m PINMeta
	if v, ok := findTLV(tlvs, 0x05); ok && len(v) == 1 {
		m.Default = v[0] != 0
	}
	if v, ok := findTLV(tlvs, 0x06); ok && len(v) == 2 {
		m.MaxRetries, m.Remaining = int(v[0]), int(v[1])
	}
	return m, nil
}

func (c *Conn) Attest(slot byte) (*x509.Certificate, error) {
	resp, err := c.sendSW(InsAttest, slot, 0x00, nil, SWIncorrectData)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(resp)
}

func (c *Conn) PINPolicy(slot byte) (byte, error) {
	if m, err := c.KeyMetadata(slot); err == nil {
		return m.PINPolicy, nil
	} else if !errors.Is(err, errors.ErrUnsupported) {
		return 0, err
	}
	cert, err := c.Attest(slot)
	if err != nil {
		return 0, err
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidKeyPolicy) && len(ext.Value) == 2 {
			return ext.Value[0], nil
		}
	}
	return 0, errors.New("missing key policy extension in attestation certificate")
}

func objTag(id uint32) []byte { return []byte{0x5c, 0x03, byte(id >> 16), byte(id >> 8), byte(id)} }

func (c *Conn) GetObject(id uint32) ([]byte, error) {
	resp, err := c.sendSW(InsGetData, 0x3f, 0xff, objTag(id), SWFileNotFound)
	if err != nil {
		return nil, err
	}
	val, err := tlvPath(resp, 0x53)
	if err != nil {
		return nil, fmt.Errorf("malformed GET DATA response: %v", err)
	}
	return bytes.Clone(val), nil
}

func (c *Conn) putObject(mgmtKey []byte, id uint32, data []byte) error {
	if err := c.authMgmtIfSet(mgmtKey); err != nil {
		return err
	}
	_, err := c.sendSW(InsPutData, 0x3f, 0xff, append(objTag(id), EncodeTLV(0x53, data)...), 0)
	return err
}

func (c *Conn) PutObject(mgmtKey []byte, id uint32, data []byte) error {
	if len(data) == 0 {
		return errors.New("cannot write empty object")
	}
	return c.putObject(mgmtKey, id, data)
}

func (c *Conn) DeleteObject(mgmtKey []byte, id uint32) error { return c.putObject(mgmtKey, id, nil) }

func (c *Conn) Certificate(slot byte) (*x509.Certificate, error) {
	raw, err := c.GetObject(SlotObjectID(slot))
	if err != nil {
		return nil, err
	}
	tlvs, err := ParseTLVs(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCert, err)
	}
	der, ok := findTLV(tlvs, 0x70)
	if !ok {
		return nil, fmt.Errorf("%w: missing tag 0x70", ErrInvalidCert)
	}
	if info, ok := findTLV(tlvs, 0x71); ok && len(info) == 1 && info[0] != 0x00 {
		return nil, fmt.Errorf("%w: compressed certificate", ErrInvalidCert)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCert, err)
	}
	return cert, nil
}

func (c *Conn) SetCertificate(mgmtKey []byte, slot byte, cert *x509.Certificate) error {
	val := append(EncodeTLV(0x70, cert.Raw), EncodeTLV(0x71, []byte{0x00})...)
	return c.PutObject(mgmtKey, SlotObjectID(slot), append(val, EncodeTLV(0xfe, nil)...))
}

func (c *Conn) ReadStoredMgmtKey() ([]byte, error) {
	raw, err := c.GetObject(ObjPrintedInfo)
	if err != nil {
		return nil, err
	}
	key, err := tlvPath(raw, 0x88, 0x89)
	return bytes.Clone(key), err
}

func (c *Conn) WriteStoredMgmtKey(mgmtKey, stored []byte) error {
	has, err := c.HasStoredMgmtKey()
	if err != nil {
		return err
	}
	if !has {
		if err := c.PutObject(mgmtKey, ObjPivmanData, EncodeTLV(0x80, EncodeTLV(0x81, []byte{0x02}))); err != nil {
			return err
		}
	}
	if len(stored) > 0 {
		return c.PutObject(mgmtKey, ObjPrintedInfo, EncodeTLV(0x88, EncodeTLV(0x89, stored)))
	}
	return nil
}

func (c *Conn) HasStoredMgmtKey() (bool, error) {
	raw, err := c.GetObject(ObjPivmanData)
	if err == nil {
		var flags []byte
		if flags, err = tlvPath(raw, 0x80, 0x81); err == nil {
			return len(flags) == 1 && flags[0]&0x02 != 0, nil
		}
	}
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return false, err
}

type TLV struct {
	Tag   uint
	Value []byte
}

func EncodeTLV(tag uint, value []byte) []byte {
	b := make([]byte, 0, 5+len(value))
	if tag > 0xff {
		b = append(b, byte(tag>>8))
	}
	b = append(b, byte(tag))
	switch n := len(value); {
	case n < 0x80:
		b = append(b, byte(n))
	case n <= 0xff:
		b = append(b, 0x81, byte(n))
	default:
		b = append(b, 0x82, byte(n>>8), byte(n))
	}
	return append(b, value...)
}

func ParseTLVs(b []byte) ([]TLV, error) {
	var out []TLV
	for len(b) > 0 {
		tag, rest := uint(b[0]), b[1:]
		if tag&0x1f == 0x1f {
			if len(rest) == 0 {
				return nil, errors.New("truncated TLV tag")
			}
			tag, rest = tag<<8|uint(rest[0]), rest[1:]
		}
		if len(rest) == 0 {
			return nil, errors.New("truncated TLV length")
		}
		n, rest := int(rest[0]), rest[1:]
		switch {
		case n == 0x81 && len(rest) >= 1:
			n, rest = int(rest[0]), rest[1:]
		case n == 0x82 && len(rest) >= 2:
			n, rest = int(rest[0])<<8|int(rest[1]), rest[2:]
		case n >= 0x80:
			return nil, errors.New("unsupported TLV length")
		}
		if len(rest) < n {
			return nil, errors.New("truncated TLV value")
		}
		out, b = append(out, TLV{Tag: tag, Value: rest[:n]}), rest[n:]
	}
	return out, nil
}

func findTLV(objs []TLV, tag uint) ([]byte, bool) {
	for _, o := range objs {
		if o.Tag == tag {
			return o.Value, true
		}
	}
	return nil, false
}

func tlvPath(b []byte, tags ...uint) ([]byte, error) {
	for _, tag := range tags {
		objs, err := ParseTLVs(b)
		if err != nil {
			return nil, err
		}
		v, ok := findTLV(objs, tag)
		if !ok {
			return nil, fmt.Errorf("%w: tag %#x", ErrNotFound, tag)
		}
		b = v
	}
	return b, nil
}
