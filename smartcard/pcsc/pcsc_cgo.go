//go:build (hardware || pcsc) && cgo && (linux || darwin)

package pcsc

/*
#cgo darwin LDFLAGS: -framework PCSC
#cgo linux pkg-config: libpcsclite

#ifdef __APPLE__
#include <PCSC/winscard.h>
#include <PCSC/wintypes.h>
#else
#include <winscard.h>
#endif
#include <stdlib.h>

#ifndef PCSCLITE_VERSION_NUMBER
#define PCSCLITE_VERSION_NUMBER ""
#endif

static LONG pcsc_transmit(SCARDHANDLE hCard, DWORD proto, const BYTE *tx, DWORD txLen, BYTE *rx, DWORD *rxLen) {
	return SCardTransmit(hCard, proto == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0, tx, txLen, NULL, rx, rxLen);
}
*/
import "C"

import (
	"bytes"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

const (
	scardEInvalidHandle      uint32 = 0x80100003
	scardEInvalidParameter   uint32 = 0x80100004
	scardEInsufficientBuffer uint32 = 0x80100008
	scardEProtoMismatch      uint32 = 0x8010000f
	maxAPDUResponseSize             = 65538 // ISO 7816-4 extended response max (65536 data + 2 SW)
)

type backend struct{}

func (backend) Readers() ([]string, error) {
	var ctx C.SCARDCONTEXT
	if rc := C.SCardEstablishContext(C.SCARD_SCOPE_SYSTEM, nil, nil, &ctx); rc != 0 {
		return nil, scardErr("SCardEstablishContext", rc)
	}
	defer C.SCardReleaseContext(ctx)

	for range 3 {
		var n C.DWORD
		if rc := C.SCardListReaders(ctx, nil, nil, &n); uint32(rc) == smartcard.SCardENoReadersAvailable {
			return nil, nil
		} else if rc != 0 {
			return nil, scardErr("SCardListReaders", rc)
		} else if n == 0 {
			return nil, nil
		}
		buf := make([]byte, int(n))
		rc := C.SCardListReaders(ctx, nil, (*C.char)(unsafe.Pointer(&buf[0])), &n)
		switch uint32(rc) {
		case 0:
			return parseMultiString(buf[:min(uint64(n), uint64(len(buf)))]), nil
		case smartcard.SCardENoReadersAvailable:
			return nil, nil
		case scardEInsufficientBuffer:
			continue
		default:
			return nil, scardErr("SCardListReaders", rc)
		}
	}
	return nil, &smartcard.Error{Op: "SCardListReaders", Code: scardEInsufficientBuffer}
}

func (backend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	var shareMode C.DWORD
	switch mode {
	case smartcard.Exclusive:
		shareMode = C.SCARD_SHARE_EXCLUSIVE
	case smartcard.Shared:
		shareMode = C.SCARD_SHARE_SHARED
	default:
		return nil, &smartcard.Error{Op: "SCardConnect", Code: scardEInvalidParameter, Msg: fmt.Sprintf("invalid share mode %d", mode)}
	}
	var ctx C.SCARDCONTEXT
	if rc := C.SCardEstablishContext(C.SCARD_SCOPE_SYSTEM, nil, nil, &ctx); rc != 0 {
		return nil, scardErr("SCardEstablishContext", rc)
	}
	cReader := C.CString(reader)
	defer C.free(unsafe.Pointer(cReader))

	var handle C.SCARDHANDLE
	var proto C.DWORD
	if rc := C.SCardConnect(ctx, cReader, shareMode, C.SCARD_PROTOCOL_T0|C.SCARD_PROTOCOL_T1, &handle, &proto); rc != 0 {
		C.SCardReleaseContext(ctx)
		return nil, scardErr("SCardConnect", rc)
	}
	if proto != C.SCARD_PROTOCOL_T0 && proto != C.SCARD_PROTOCOL_T1 {
		C.SCardDisconnect(handle, C.SCARD_LEAVE_CARD)
		C.SCardReleaseContext(ctx)
		return nil, &smartcard.Error{Op: "SCardConnect", Code: scardEProtoMismatch, Msg: fmt.Sprintf("unsupported protocol %#x", uint32(proto))}
	}
	return &conn{ctx: ctx, handle: handle, proto: proto}, nil
}

type conn struct {
	mu      sync.Mutex
	ctx     C.SCARDCONTEXT
	handle  C.SCARDHANDLE
	proto   C.DWORD
	recvBuf []byte
	closed  bool
}

func (c *conn) CardInfo() (smartcard.CardInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out smartcard.CardInfo
	if c.closed {
		return out, &smartcard.Error{Op: "SCardStatus", Code: scardEInvalidHandle}
	}
	var atr [C.MAX_ATR_SIZE]byte
	n := C.DWORD(len(atr))
	// PCSC.framework requires a length pointer even when no reader-name
	// buffer is requested. Request only the name length, never its contents.
	var readerNameLen, state, proto C.DWORD
	rc := C.SCardStatus(c.handle, nil, &readerNameLen, &state, &proto, (*C.BYTE)(unsafe.Pointer(&atr[0])), &n)
	if err := scardErr("SCardStatus", rc); err != nil {
		return out, err
	}
	if n == 0 || uint64(n) > uint64(len(atr)) {
		return out, fmt.Errorf("pcsc: invalid ATR length %d", n)
	}
	switch proto {
	case C.SCARD_PROTOCOL_T0:
		out.Protocol = "T=0"
	case C.SCARD_PROTOCOL_T1:
		out.Protocol = "T=1"
	default:
		return out, fmt.Errorf("pcsc: unknown active protocol %#x", proto)
	}
	out.ATR = bytes.Clone(atr[:n])
	if runtime.GOOS == "darwin" {
		out.Stack = "PCSC.framework"
	} else {
		out.Stack = "pcsc-lite"
		out.BuildVersion = C.PCSCLITE_VERSION_NUMBER
	}
	return out, nil
}

func (c *conn) Begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return &smartcard.Error{Op: "SCardBeginTransaction", Code: scardEInvalidHandle}
	}
	return scardErr("SCardBeginTransaction", C.SCardBeginTransaction(c.handle))
}

func (c *conn) End() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return &smartcard.Error{Op: "SCardEndTransaction", Code: scardEInvalidHandle}
	}
	return scardErr("SCardEndTransaction", C.SCardEndTransaction(c.handle, C.SCARD_LEAVE_CARD))
}

func (c *conn) Transmit(cmd []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, &smartcard.Error{Op: "SCardTransmit", Code: scardEInvalidHandle}
	}
	var txPtr *C.BYTE
	if len(cmd) > 0 {
		txPtr = (*C.BYTE)(unsafe.Pointer(&cmd[0]))
	}
	if len(c.recvBuf) < maxAPDUResponseSize {
		c.recvBuf = make([]byte, maxAPDUResponseSize)
	}
	rxLen := C.DWORD(len(c.recvBuf))
	if rc := C.pcsc_transmit(c.handle, c.proto, txPtr, C.DWORD(len(cmd)), (*C.BYTE)(unsafe.Pointer(&c.recvBuf[0])), &rxLen); rc != 0 {
		return nil, scardErr("SCardTransmit", rc)
	}
	n := int(min(uint64(rxLen), uint64(len(c.recvBuf))))
	return bytes.Clone(c.recvBuf[:n]), nil
}

// Close waits for any Begin, End, Transmit, or CardInfo call on this connection
// to return before disconnecting. pcsc-lite cannot cancel SCardBeginTransaction,
// and concurrent SCardDisconnect is not safe on all platforms.
func (c *conn) Close(d smartcard.Disposition) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return &smartcard.Error{Op: "SCardDisconnect", Code: scardEInvalidHandle}
	}
	var disp C.DWORD
	switch d {
	case smartcard.LeaveCard:
		disp = C.SCARD_LEAVE_CARD
	case smartcard.ResetCard:
		disp = C.SCARD_RESET_CARD
	case smartcard.UnpowerCard:
		disp = C.SCARD_UNPOWER_CARD
	default:
		return &smartcard.Error{Op: "SCardDisconnect", Code: scardEInvalidParameter, Msg: fmt.Sprintf("invalid disposition %d", d)}
	}
	c.closed = true
	c.recvBuf = nil
	discRC := C.SCardDisconnect(c.handle, disp)
	relRC := C.SCardReleaseContext(c.ctx)
	if discRC != 0 {
		return scardErr("SCardDisconnect", discRC)
	}
	return scardErr("SCardReleaseContext", relRC)
}

func scardErr(op string, rc C.LONG) error {
	if rc == 0 {
		return nil
	}
	return &smartcard.Error{Op: op, Code: uint32(rc)}
}

func parseMultiString(b []byte) []string {
	var out []string
	for len(b) > 0 && b[0] != 0 {
		s, rest, _ := bytes.Cut(b, []byte{0})
		out, b = append(out, string(s)), rest
	}
	return out
}
