package mux

import (
	"context"
	"math"
	"sync"
	"time"
)

// TokenBucket implements a thread-safe per-account AIMD rate limiter to maximize speed while avoiding FLOOD_WAIT.
type TokenBucket struct {
	mu          sync.Mutex
	maxRate     float64
	ratePerSec  float64
	burst       float64
	tokens      float64
	lastRefill  time.Time
	lastRecover time.Time
	pauseUntil  time.Time
}

// NewTokenBucket creates a token bucket allowing ratePerSec packets/sec with a small burst.
func NewTokenBucket(ratePerSec float64) *TokenBucket {
	if ratePerSec <= 0 {
		ratePerSec = 20.0
	}
	burst := math.Max(4.0, math.Ceil(ratePerSec*0.45))
	now := time.Now()
	return &TokenBucket{
		maxRate:     ratePerSec,
		ratePerSec:  ratePerSec,
		burst:       burst,
		tokens:      burst,
		lastRefill:  now,
		lastRecover: now,
	}
}

// Rate returns the current active packets/sec rate.
func (tb *TokenBucket) Rate() float64 {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	return tb.ratePerSec
}

// SetRate updates both the target ceiling (maxRate) and current token generation rate dynamically.
func (tb *TokenBucket) SetRate(ratePerSec float64) {
	if ratePerSec <= 0 {
		return
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.maxRate = ratePerSec
	tb.ratePerSec = ratePerSec
	tb.burst = math.Max(4.0, math.Ceil(ratePerSec*0.45))
	if tb.tokens > tb.burst {
		tb.tokens = tb.burst
	}
}

// Backoff reduces the rate (multiplicative decrease, floor 5.0 PPS) and pauses transmission for pauseDur.
func (tb *TokenBucket) Backoff(pauseDur time.Duration) float64 {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	next := tb.ratePerSec * 0.60
	if next < 5.0 {
		next = 5.0
	}
	tb.ratePerSec = next
	tb.burst = math.Max(2.0, math.Ceil(next*0.35))
	tb.tokens = 0
	now := time.Now()
	tb.lastRefill = now
	tb.lastRecover = now
	if pauseDur > 0 {
		until := now.Add(pauseDur)
		if until.After(tb.pauseUntil) {
			tb.pauseUntil = until
		}
	}
	return next
}

// RecordSuccess gently ramps the rate back up toward maxRate (additive increase) after clean sends.
func (tb *TokenBucket) RecordSuccess() {
	tb.mu.Lock()
	if tb.ratePerSec < tb.maxRate {
		now := time.Now()
		if now.Sub(tb.lastRecover) >= 4*time.Second {
			tb.lastRecover = now
			tb.ratePerSec = math.Min(tb.maxRate, tb.ratePerSec+1.5)
			tb.burst = math.Max(4.0, math.Ceil(tb.ratePerSec*0.45))
		}
	}
	tb.mu.Unlock()
}

// Wait blocks until 1 packet token is available (and any FLOOD_WAIT pause expired) or ctx is cancelled.
func (tb *TokenBucket) Wait(ctx context.Context) error {
	for {
		tb.mu.Lock()
		now := time.Now()
		if now.Before(tb.pauseUntil) {
			waitDur := tb.pauseUntil.Sub(now)
			tb.mu.Unlock()
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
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
