package mux

import (
	"context"
	"sync"
	"time"

	"tgcalltunnel/pkg/crypto"
	"tgcalltunnel/pkg/proto"
)

// HybridUploadFunc uploads an encrypted large downlink blob via Telegram File API and returns its FileRefPayload.
type HybridUploadFunc func(ctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error)

// BatcherConfig configures per-pair frame accumulation, rate limiting, and optional hybrid file downlink.
type BatcherConfig struct {
	BatchInterval        time.Duration
	MaxChunkBytes        int
	MaxPPS               float64
	Box                  *crypto.Box
	SendSignaling        func(ctx context.Context, encryptedPacket []byte) error
	HybridEnabled        bool
	HybridThresholdBytes int
	HybridMaxBlockBytes  int
	HybridUpload         HybridUploadFunc
}

// Batcher accumulates outgoing mux frames over a 15-35ms window up to MaxChunkBytes,
// encrypts each batch with ChaCha20-Poly1305, and paces transmission via TokenBucket.
type Batcher struct {
	cfg     BatcherConfig
	limiter *TokenBucket

	mu         sync.Mutex
	prioQueue  []proto.Frame
	dataQueue  []proto.Frame
	queuedBytes int
	notifyCh   chan struct{}
}

// NewBatcher creates a per-call-pair Batcher.
func NewBatcher(cfg BatcherConfig) *Batcher {
	if cfg.BatchInterval <= 0 {
		cfg.BatchInterval = 25 * time.Millisecond
	}
	if cfg.MaxChunkBytes < 512 {
		cfg.MaxChunkBytes = 8192
	}
	if cfg.MaxPPS <= 0 {
		cfg.MaxPPS = 12.0
	}
	if cfg.HybridThresholdBytes <= 0 {
		cfg.HybridThresholdBytes = 96 * 1024
	}
	if cfg.HybridMaxBlockBytes <= 0 {
		cfg.HybridMaxBlockBytes = 384 * 1024
	}
	return &Batcher{
		cfg:      cfg,
		limiter:  NewTokenBucket(cfg.MaxPPS),
		notifyCh: make(chan struct{}, 1),
	}
}

// MaxPlainFramePayload returns the largest single FrameData payload that fits inside one encrypted batch.
func (b *Batcher) MaxPlainFramePayload() int {
	overhead := 64
	if b.cfg.Box != nil {
		overhead = b.cfg.Box.Overhead()
	}
	// Subtract crypto overhead + 9B frame header + 4B ChunkSeq + safety margin
	avail := b.cfg.MaxChunkBytes - overhead - proto.FrameHeaderSize - 16
	if avail < 256 {
		avail = 256
	}
	return avail
}

// Enqueue adds a frame to the priority or bulk queue and wakes the flush loop if full or previously empty.
func (b *Batcher) Enqueue(f proto.Frame) {
	b.mu.Lock()
	wasEmpty := len(b.prioQueue) == 0 && len(b.dataQueue) == 0
	if f.Type.IsPriority() {
		b.prioQueue = append(b.prioQueue, f)
	} else {
		b.dataQueue = append(b.dataQueue, f)
	}
	b.queuedBytes += f.WireSize()
	shouldWake := wasEmpty || b.queuedBytes >= b.maxBatchPlainBytes()
	b.mu.Unlock()

	if shouldWake {
		select {
		case b.notifyCh <- struct{}{}:
		default:
		}
	}
}

// DrainRemaining extracts all unsent frames (used on pair failover so zero frames are lost).
func (b *Batcher) DrainRemaining() []proto.Frame {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]proto.Frame, 0, len(b.prioQueue)+len(b.dataQueue))
	out = append(out, b.prioQueue...)
	out = append(out, b.dataQueue...)
	b.prioQueue = nil
	b.dataQueue = nil
	b.queuedBytes = 0
	return out
}

func (b *Batcher) maxBatchPlainBytes() int {
	overhead := 32
	if b.cfg.Box != nil {
		overhead = b.cfg.Box.Overhead()
	}
	limit := b.cfg.MaxChunkBytes - overhead
	if limit < 300 {
		limit = 300
	}
	return limit
}

// Run executes the batching + encryption + rate-limited send loop until ctx is cancelled or SendSignaling fails.
func (b *Batcher) Run(ctx context.Context) error {
	for {
		b.mu.Lock()
		empty := len(b.prioQueue) == 0 && len(b.dataQueue) == 0
		full := b.queuedBytes >= b.maxBatchPlainBytes()
		b.mu.Unlock()

		if empty {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-b.notifyCh:
			}
		}

		// Accumulate frames over BatchInterval unless we already filled a full chunk.
		if !full && b.cfg.BatchInterval > 0 {
			timer := time.NewTimer(b.cfg.BatchInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		// Flush all ready batches
		for {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Check if hybrid_file_downlink should handle a large queued bulk burst
			if b.shouldFlushHybrid() {
				if err := b.flushHybridBlock(ctx); err == nil {
					continue
				}
				// On hybrid error, seamlessly fall through to normal signaling flush!
			}

			batch := b.popNextBatch(b.maxBatchPlainBytes())
			if len(batch) == 0 {
				break
			}

			if err := b.limiter.Wait(ctx); err != nil {
				b.requeueFront(batch)
				return err
			}

			plain := proto.EncodeBatch(batch)
			wire := plain
			if b.cfg.Box != nil {
				var err error
				wire, err = b.cfg.Box.SealPacket(plain)
				if err != nil {
					return err
				}
			}
			if err := b.cfg.SendSignaling(ctx, wire); err != nil {
				// Requeue unsent batch so PoolManager can drain & re-route it to another pair!
				b.requeueFront(batch)
				return err
			}
		}
	}
}

func (b *Batcher) shouldFlushHybrid() bool {
	if !b.cfg.HybridEnabled || b.cfg.HybridUpload == nil || b.cfg.Box == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	dataBytes := 0
	for _, f := range b.dataQueue {
		dataBytes += f.WireSize()
		if dataBytes >= b.cfg.HybridThresholdBytes {
			return true
		}
	}
	return false
}

func (b *Batcher) flushHybridBlock(ctx context.Context) error {
	b.mu.Lock()
	var blockFrames []proto.Frame
	total := 0
	for len(b.dataQueue) > 0 {
		f := b.dataQueue[0]
		if len(blockFrames) > 0 && total+f.WireSize() > b.cfg.HybridMaxBlockBytes {
			break
		}
		blockFrames = append(blockFrames, f)
		b.dataQueue = b.dataQueue[1:]
		total += f.WireSize()
		b.queuedBytes -= f.WireSize()
	}
	if b.queuedBytes < 0 {
		b.queuedBytes = 0
	}
	b.mu.Unlock()

	if len(blockFrames) == 0 {
		return nil
	}

	plain := proto.EncodeBatch(blockFrames)
	cipherBlob, nonce, err := b.cfg.Box.SealFileBlock(plain)
	if err != nil {
		b.requeueDataFront(blockFrames)
		return err
	}

	ref, err := b.cfg.HybridUpload(ctx, cipherBlob, nonce)
	if err != nil {
		b.requeueDataFront(blockFrames)
		return err
	}

	// Enqueue high-priority FrameFileRef so client downloads & injects frames immediately.
	b.Enqueue(proto.Frame{
		Type:     proto.FrameFileRef,
		StreamID: 0,
		Payload:  ref.Encode(),
	})
	return nil
}

func (b *Batcher) popNextBatch(maxBytes int) []proto.Frame {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.prioQueue) == 0 && len(b.dataQueue) == 0 {
		return nil
	}

	var batch []proto.Frame
	used := 0

	for len(b.prioQueue) > 0 {
		f := b.prioQueue[0]
		ws := f.WireSize()
		if len(batch) > 0 && used+ws > maxBytes {
			break
		}
		batch = append(batch, f)
		b.prioQueue = b.prioQueue[1:]
		used += ws
		b.queuedBytes -= ws
	}

	for len(b.dataQueue) > 0 {
		f := b.dataQueue[0]
		ws := f.WireSize()
		if len(batch) > 0 && used+ws > maxBytes {
			break
		}
		batch = append(batch, f)
		b.dataQueue = b.dataQueue[1:]
		used += ws
		b.queuedBytes -= ws
	}

	if b.queuedBytes < 0 {
		b.queuedBytes = 0
	}
	return batch
}

func (b *Batcher) requeueFront(frames []proto.Frame) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var prio, data []proto.Frame
	for _, f := range frames {
		b.queuedBytes += f.WireSize()
		if f.Type.IsPriority() {
			prio = append(prio, f)
		} else {
			data = append(data, f)
		}
	}
	b.prioQueue = append(prio, b.prioQueue...)
	b.dataQueue = append(data, b.dataQueue...)
}

func (b *Batcher) requeueDataFront(frames []proto.Frame) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range frames {
		b.queuedBytes += f.WireSize()
	}
	b.dataQueue = append(frames, b.dataQueue...)
}
