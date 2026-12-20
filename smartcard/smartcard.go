// Package smartcard defines the pure-Go smart card transport contract used by
// fakeyk, hwtest, and downstream PIV clients.
package smartcard

import "fmt"

// Version is a smart card applet/firmware semantic version.
type Version struct {
	Major, Minor, Patch int
}

// String formats the version as "major.minor.patch".
func (v Version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// Backend provides access to smart card readers and connections.
type Backend interface {
	// Readers returns the names of all available smart card readers.
	Readers() ([]string, error)

	// Connect opens a connection to the card in the named reader.
	Connect(reader string, mode ShareMode) (Conn, error)
}

// ShareMode controls whether a card connection may be shared with other
// connections (corresponding to PC/SC SCardConnect share modes).
type ShareMode int

const (
	// Exclusive requires sole access to the card; connecting fails if any other
	// connection is open, and subsequent connections fail until this one closes.
	Exclusive ShareMode = iota
	// Shared allows concurrent shared connections from this or other processes.
	// All connections share the card's single session state.
	Shared
)

// Disposition specifies the action taken on the card when closing a connection
// (corresponding to PC/SC SCardDisconnect dispositions).
type Disposition int

const (
	// LeaveCard leaves the card powered and unmodified, preserving the selected
	// applet and PIN verification state for subsequent connections.
	LeaveCard Disposition = iota
	// ResetCard performs a warm reset of the card, clearing session state.
	ResetCard
	// UnpowerCard powers the card down (cold reset), clearing session state.
	UnpowerCard
)

// Conn is an active connection to a smart card.
type Conn interface {
	// Begin starts a card transaction until End is called, blocking commands
	// from other connections in the meantime.
	Begin() error

	// End finishes the transaction started by Begin.
	End() error

	// Transmit sends a command APDU and returns the raw response APDU,
	// including the trailing two-byte status word.
	Transmit(cmd []byte) ([]byte, error)

	// Close disconnects from the card using the given disposition.
	Close(d Disposition) error
}

// CardInfo is transport provenance for an already-open handle. BuildVersion,
// when available, identifies the PC/SC headers, not the running service.
type CardInfo struct {
	ATR                           []byte
	Protocol, Stack, BuildVersion string
}

// CardInfoProvider is an optional capability of Conn. It does not reconnect,
// transmit any command, or expose the underlying card handle.
type CardInfoProvider interface {
	CardInfo() (CardInfo, error)
}

// PCSCErr is implemented by errors carrying an underlying PC/SC status code.
type PCSCErr interface {
	error
	PCSCCode() uint32
}

// Standard PC/SC status codes returned by WinSCard and pcsc-lite.
const (
	SCardEUnknownReader      uint32 = 0x80100009
	SCardESharingViolation   uint32 = 0x8010000b
	SCardEReaderUnavailable  uint32 = 0x80100017
	SCardENoReadersAvailable uint32 = 0x8010002e
	SCardWResetCard          uint32 = 0x80100068
)

// Error represents a smart card transport error with an associated PC/SC status code.
type Error struct {
	Op   string
	Code uint32
	Msg  string
}

func (e *Error) Error() string {
	if e.Msg != "" {
		if e.Op != "" {
			return fmt.Sprintf("smartcard: %s: %s (0x%08x)", e.Op, e.Msg, e.Code)
		}
		return fmt.Sprintf("smartcard: %s (0x%08x)", e.Msg, e.Code)
	}
	if e.Op != "" {
		return fmt.Sprintf("smartcard: %s: status 0x%08x", e.Op, e.Code)
	}
	return fmt.Sprintf("smartcard: status 0x%08x", e.Code)
}

// PCSCCode returns the underlying PC/SC status code.
func (e *Error) PCSCCode() uint32 { return e.Code }
