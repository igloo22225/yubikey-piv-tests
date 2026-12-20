package collect

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/igloo22225/yubikey-piv-tests/internal/pivtest"
)

// Exercise the documented cached-touch workflow on one disposable signing
// key. Successful signatures and elapsed times are observable through PC/SC;
// physical touches themselves are operator observations, not card responses.
func lifeCachedTouch(c lifeCard) error {
	if err := c.provision(); err != nil {
		return err
	}
	const slot = pivtest.SlotSignature
	pub, err := c.generate("generate", slot, pivtest.AlgECCP256, pivtest.PINPolicyOnce, pivtest.TouchPolicyCached)
	if err != nil {
		return err
	}
	c.Fact("requested_touch_policy", "cached")
	c.Fact("physical_touches", "unknown")
	if err := c.at("verify_pin").VerifyPIN(lifePIN); err != nil {
		return err
	}
	elapsed := make([]int64, 0, 3)
	for i := 1; i <= 3; i++ {
		if i == 3 {
			const wait = 20 * time.Second
			if c.Conn.(*deviceConn).simulated {
				clock, ok := c.Backend.(*deviceBackend).b.(interface {
					AdvanceReader(string, time.Duration) error
				})
				if !ok {
					return errors.New("cannot advance the simulator clock")
				}
				if err := clock.AdvanceReader(c.Reader, wait); err != nil {
					return err
				}
			} else if err := idleWallWait(c.ctx, wait); err != nil {
				return err
			}
			c.Fact("cache_wait_seconds", 20)
		}
		digest := sha256.Sum256([]byte(fmt.Sprintf("PIV cached touch signature fixture %d", i)))
		start := time.Now()
		if _, err := c.at(fmt.Sprintf("sign_%d", i)).Sign(slot, pivtest.AlgECCP256, pub, digest[:], ""); err != nil {
			return err
		}
		elapsed = append(elapsed, time.Since(start).Milliseconds())
		c.Fact("signatures_verified", i)
	}
	c.result.Volatile = map[string]any{"signature_duration_ms": elapsed}
	return nil
}
