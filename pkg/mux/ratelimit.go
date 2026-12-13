package mux

import (
	"context"
	"math"
	"sync"
	"time"
)

// TokenBucket implements a thread-safe per-account rate limiter to prevent Telegram FLOOD_WAIT.
type TokenBucket struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	lastRefill time.Time
}

// NewTokenBucket creates a token bucket allowing ratePerSec packets/sec with a small burst.
func NewTokenBucket(ratePerSec float64) *TokenBucket {
	if ratePerSec <= 0 {
		ratePerSec = 12.0
	}
	burst := math.Max(2.0, math.Ceil(ratePerSec*0.35))
	return &TokenBucket{
		ratePerSec: ratePerSec,
		burst:      burst,
		tokens:     burst,
		lastRefill: time.Now(),
	}
}

// SetRate updates the token generation rate dynamically.
func (tb *TokenBucket) SetRate(ratePerSec float64) {
	if ratePerSec <= 0 {
		return
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.ratePerSec = ratePerSec
	tb.burst = math.Max(2.0, math.Ceil(ratePerSec*0.35))
	if tb.tokens > tb.burst {
		tb.tokens = tb.burst
	}
}

// Wait blocks until 1 packet token is available or ctx is cancelled.
func (tb *TokenBucket) Wait(ctx context.Context) error {
	for {
		tb.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(tb.lastRefill).Seconds()
		if elapsed > 0 {
			tb.tokens = math.Min(tb.burst, tb.tokens+elapsed*tb.ratePerSec)
			tb.lastRefill = now
		}
		if tb.tokens >= 1.0 {
			tb.tokens -= 1.0
			tb.mu.Unlock()
			return nil
		}
		deficit := 1.0 - tb.tokens
		waitDur := time.Duration((deficit / tb.ratePerSec) * float64(time.Second))
		tb.mu.Unlock()

		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
