package fakeyk

import "context"

// WithTouchFunc installs fn as the card's touch function, as if by
// [Card.SetTouchFunc].
func WithTouchFunc(fn func(context.Context) bool) Option {
	return func(o *cardOptions) {
		o.touchFunc = fn
	}
}

// SetTouchFunc makes future touch-requiring operations that the touch cache
// does not satisfy call fn to model the physical touch. It replaces the
// setting of [Card.SetTouch], and a later SetTouch call removes fn. Passing nil
// restores the default of satisfying touch prompts immediately.
//
// fn runs on the goroutine sending the command, without holding the card's
// lock, so it may block while the test calls other Card methods such as
// [Card.Advance], [Card.Touches], or [Card.Unplug], or closes connections.
// Until fn returns, Begin and Transmit block on every connection, so fn must
// not wait for commands on the card.
//
// If fn returns true, the touch succeeds: it counts toward [Card.Touches] and,
// for TouchPolicyCached, starts the cache window at the card's clock when fn
// returns. If fn returns false, the operation fails with status 6982 like
// SetTouch(false), without counting a touch. Whether it consumes the VERIFY
// required by PINPolicyAlways depends on the firmware: where failed
// signatures do not age the PIN, as on [Firmware571] and newer, a denied touch
// leaves a fresh VERIFY usable; where every command ages the PIN, as on
// [Firmware437] and [Firmware543FIPS], a denied touch ages it like any other
// command, so the next signature needs another VERIFY.
//
// ctx is canceled when the connection sending the command becomes unusable
// while fn runs: the card is unplugged, the connection is closed, or another
// connection resets the card. The command then fails with the connection's
// error (such as SCardEReaderUnavailable after [Card.Unplug]), whatever fn
// returns.
func (c *Card) SetTouchFunc(fn func(context.Context) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.touchFunc = fn
	c.untouched = false
}

// awaitTouch calls the touch function for the command c.inCommand is running,
// releasing c.mu while it blocks. The caller must hold c.mu, which is held
// again on return, even if the touch function panics. c.inCommand stays set
// meanwhile, so conn.wait keeps other commands and transactions out.
//
// If the connection became unusable while waiting, awaitTouch returns its
// error.
func (c *Card) awaitTouch() (bool, error) {
	cn, fn := c.inCommand, c.touchFunc
	ctx, cancel := context.WithCancel(context.Background())
	c.touchCancel = cancel
	defer func() {
		c.touchCancel = nil
		cancel()
		// Waiters reacquire c.mu only after conn.Transmit clears c.inCommand.
		c.released.Broadcast()
	}()
	touched := func() bool {
		c.mu.Unlock()
		defer c.mu.Lock()
		return fn(ctx)
	}()
	if err := cn.usable("transmit"); err != nil {
		return false, err
	}
	return touched, nil
}

// interruptTouch cancels the running touch function, if any, once the
// connection waiting for it is unusable. The caller must hold c.mu.
func (c *Card) interruptTouch() {
	if c.touchCancel != nil && c.inCommand.usable("transmit") != nil {
		c.touchCancel()
	}
}
