package fakeyk

import (
	"errors"
	"slices"
	"sync"

	"github.com/igloo22225/yubikey-piv-tests/smartcard"
)

// FaultAction selects whether a [FaultRule] fires before or after the matching
// command reaches the underlying connection.
type FaultAction int

const (
	// FaultBeforeTransmit drops the command: it never reaches the underlying
	// connection, so the card state is unchanged.
	FaultBeforeTransmit FaultAction = iota
	// FaultAfterTransmit drops the response: the command is sent to the
	// underlying connection (committing any card state change), its response is
	// discarded, and the rule's error is returned instead.
	FaultAfterTransmit
)

// Synthetic PC/SC transport errors for [FaultRule.Err] and
// [FaultRule.StickyErr].
var (
	// ErrFaultNotTransacted is SCARD_E_NOT_TRANSACTED (0x80100016).
	ErrFaultNotTransacted error = &smartcard.Error{Op: "transmit", Code: 0x80100016, Msg: "transaction failed"}

	// ErrFaultResetCard is SCARD_W_RESET_CARD (0x80100068).
	ErrFaultResetCard error = &smartcard.Error{Op: "transmit", Code: smartcard.SCardWResetCard, Msg: "card was reset"}

	// ErrFaultReaderUnavailable is SCARD_E_READER_UNAVAILABLE (0x80100017).
	ErrFaultReaderUnavailable error = &smartcard.Error{Op: "transmit", Code: smartcard.SCardEReaderUnavailable, Msg: "reader unavailable"}
)

// FaultRule describes a transport fault injected by a [FaultBackend].
type FaultRule struct {
	// Match selects the command APDUs the rule applies to; nil matches every
	// command. Each segment of a chained command is a separate APDU. Match is
	// called with the FaultBackend's lock held, so it must not call
	// FaultBackend methods. It must not retain or modify cmd.
	Match func(cmd []byte) bool

	// After is the number of matching commands passed through unchanged before
	// the rule fires.
	After int

	// Count is the number of times the rule fires: 0 means once, and a
	// negative value means unlimited. Exhausted rules are discarded.
	Count int

	// Action selects whether the command reaches the card before the fault.
	Action FaultAction

	// Err is returned by Transmit when the rule fires. If nil, it defaults to
	// [ErrFaultResetCard].
	//
	// For FaultAfterTransmit, if the underlying Transmit fails, its error is
	// joined after Err: [errors.As] still finds Err's PC/SC code first, while
	// [errors.Is] still detects card failures such as [ErrNotModeled].
	Err error

	// InvalidateConn permanently breaks the connection the rule fired on. The
	// connection breaks as the rule fires, before a FaultAfterTransmit command
	// is sent, so every later Begin, End, and Transmit call on it fails without
	// reaching the card, even while the firing Transmit is still running. Such
	// calls return StickyErr if non-nil, otherwise Err. Close is still
	// forwarded, and must be called to release the underlying connection (and
	// any exclusive access or transaction it holds). Other connections,
	// including ones opened later, are unaffected.
	InvalidateConn bool

	// StickyErr, if non-nil, replaces Err for calls on a connection broken by
	// InvalidateConn.
	StickyErr error

	// OnFault, if non-nil, is called each time the rule fires, after the
	// command reached the card for FaultAfterTransmit, and before Transmit
	// returns. It is called without the FaultBackend's lock held, so it may
	// call FaultBackend and [Card] methods (such as ClearRules or
	// [Card.Unplug]). It must not retain or modify cmd.
	OnFault func(cmd []byte)
}

// MatchINS returns a [FaultRule.Match] function matching commands with
// instruction byte ins.
func MatchINS(ins byte) func([]byte) bool {
	return func(cmd []byte) bool { return len(cmd) >= 2 && cmd[1] == ins }
}

// MatchHeader returns a [FaultRule.Match] function matching commands with
// instruction byte ins and parameters p1 and p2, regardless of class byte.
func MatchHeader(ins, p1, p2 byte) func([]byte) bool {
	return func(cmd []byte) bool {
		return len(cmd) >= 4 && cmd[1] == ins && cmd[2] == p1 && cmd[3] == p2
	}
}

// FaultBackend is a [smartcard.Backend] that wraps another backend and injects
// transport faults into Transmit calls on its connections, as described by an
// ordered list of [FaultRule]s shared by all connections.
//
// For each command, the first rule whose Match accepts it claims it, and later
// rules never see it. The command counts toward the claiming rule's After; if
// the rule already let After matching commands through, it fires. Other
// commands are forwarded unchanged.
//
// A FaultBackend is safe for concurrent use.
type FaultBackend struct {
	inner smartcard.Backend

	mu       sync.Mutex
	rules    []faultRule
	injected int
}

type faultRule struct {
	FaultRule
	matched, fired int
}

func newFaultRule(r FaultRule) faultRule {
	if r.Err == nil {
		r.Err = ErrFaultResetCard
	}
	if r.StickyErr == nil {
		r.StickyErr = r.Err
	}
	return faultRule{FaultRule: r}
}

// NewFaultBackend returns a FaultBackend wrapping inner with the given rules.
func NewFaultBackend(inner smartcard.Backend, rules ...FaultRule) *FaultBackend {
	b := &FaultBackend{inner: inner}
	for _, r := range rules {
		b.rules = append(b.rules, newFaultRule(r))
	}
	return b
}

// AddRule appends a rule, evaluated after all existing rules.
func (b *FaultBackend) AddRule(rule FaultRule) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rules = append(b.rules, newFaultRule(rule))
}

// ClearRules removes all rules. Connections already broken by InvalidateConn
// stay broken.
func (b *FaultBackend) ClearRules() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rules = nil
}

// Injected returns the total number of faults injected so far, including by
// rules since removed.
func (b *FaultBackend) Injected() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.injected
}

// Readers returns the readers of the wrapped backend.
func (b *FaultBackend) Readers() ([]string, error) {
	return b.inner.Readers()
}

// Connect opens a connection on the wrapped backend, subject to the rules.
func (b *FaultBackend) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	c, err := b.inner.Connect(reader, mode)
	if err != nil {
		return nil, err
	}
	return &faultConn{b: b, inner: c}, nil
}

// claim evaluates the rules for cmd sent on c, and returns the rule that
// fires, if any. It fails if c was broken by an earlier fault. A firing
// InvalidateConn rule breaks c atomically with counting the fault, so calls
// racing with the firing Transmit never reach the underlying connection.
func (b *FaultBackend) claim(c *faultConn, cmd []byte) (rule FaultRule, fire bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c.broken != nil {
		return FaultRule{}, false, c.broken
	}
	for i := range b.rules {
		r := &b.rules[i]
		if r.Match != nil && !r.Match(cmd) {
			continue
		}
		r.matched++
		if r.matched <= r.After {
			return FaultRule{}, false, nil
		}
		r.fired++
		b.injected++
		rule = r.FaultRule
		if rule.InvalidateConn {
			c.broken = rule.StickyErr
		}
		if r.Count >= 0 && r.fired >= max(r.Count, 1) {
			b.rules = slices.Delete(b.rules, i, i+1)
		}
		return rule, true, nil
	}
	return FaultRule{}, false, nil
}

type faultConn struct {
	b     *FaultBackend
	inner smartcard.Conn

	// broken is the error returned by all calls but Close once an
	// InvalidateConn rule fired on this connection. It is set by claim, before
	// the firing Transmit reaches the underlying connection. Guarded by b.mu.
	broken error
}

func (c *faultConn) usable() error {
	c.b.mu.Lock()
	defer c.b.mu.Unlock()
	return c.broken
}

func (c *faultConn) Begin() error {
	if err := c.usable(); err != nil {
		return err
	}
	return c.inner.Begin()
}

func (c *faultConn) End() error {
	if err := c.usable(); err != nil {
		return err
	}
	return c.inner.End()
}

func (c *faultConn) Transmit(cmd []byte) ([]byte, error) {
	r, fire, err := c.b.claim(c, cmd)
	if err != nil {
		return nil, err
	}
	if !fire {
		return c.inner.Transmit(cmd)
	}
	var innerErr error
	if r.Action == FaultAfterTransmit {
		_, innerErr = c.inner.Transmit(cmd)
	}
	if r.OnFault != nil {
		r.OnFault(cmd)
	}
	if innerErr != nil {
		return nil, errors.Join(r.Err, innerErr)
	}
	return nil, r.Err
}

func (c *faultConn) Close(d smartcard.Disposition) error {
	return c.inner.Close(d)
}
