package mux

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"tgcalltunnel/pkg/crypto"
	"tgcalltunnel/pkg/proto"
)

// HybridUploadFunc uploads an encrypted large downlink blob via Telegram File API and returns its FileRefPayload.
type HybridUploadFunc func(ctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error)

// SendErrorAction tells Batcher how to react to a SendSignaling RPC error without importing tgtransport.
type SendErrorAction int

const (
	// SendErrFatal terminates Batcher.Run immediately so PoolManager can redial, cooldown, or mark DEAD.
	SendErrFatal SendErrorAction = iota
	// SendErrTransient tolerates isolated hiccups (ARQ recovers them) and aborts only after consecutive failures.
	SendErrTransient
	// SendErrThrottle backs off AIMD TokenBucket PPS and pauses for Wait without tearing down the call.
	SendErrThrottle
	// SendErrChunkTooLarge halves the runtime MaxChunkBytes on this call without tearing it down.
	SendErrChunkTooLarge
)

const (
	// FQ-CoDel style sparse-flow detection thresholds:
	// Small interactive streams (Telegram MTProto pings/acks, chat texts, TLS handshakes, SSH)
	// send small frames (<= 1024B) at low volume (<= 6KB/s) and stay in sparseOrder ahead of bulk transfers.
	// Bulk photo uploads & file downloads (1340B-1460B TCP MSS segments) immediately go to bulkOrder so they
	// coalesce into full 16-24KB signaling batches and NEVER starve interactive Telegram connections!
	sparseMaxFramePayload = 1024
	sparseWindowBytes     = 6144
)

// BatcherConfig configures per-pair fair frame scheduling, pipelined RPCs, AIMD rate limiting, ARQ, and optional hybrid downlink.
type BatcherConfig struct {
	BatchInterval        time.Duration
	MaxChunkBytes        int
	MaxPPS               float64
	MaxInflight          int
	Box                  *crypto.Box
	Reliable             *ReliableLink
	SendSignaling        func(ctx context.Context, encryptedPacket []byte) error
	ClassifySendError    func(err error) (SendErrorAction, time.Duration)
	HybridEnabled        bool
	HybridThresholdBytes int
	HybridMaxBlockBytes  int
	HybridUpload         HybridUploadFunc
}

type rawPrioItem struct {
	pkt          []byte
	isRetransmit bool
}

type streamQueue struct {
	sid         uint32
	frames      []proto.Frame
	queuedBytes int
	inSparse    bool
	inBulk      bool
	windowStart time.Time
	windowBytes int
}

// Batcher schedules outgoing frames across a 3-tier FQ-CoDel fair queue:
//   - Tier 0: ARQ retransmissions & pure ACKs (rawPrioQueue)
//   - Tier 1: Control frames & DNS/UDP (prioQueue)
//   - Tier 2: Sparse interactive streams (sparseOrder, round-robin)
//   - Tier 3: Bulk streams (bulkOrder, per-stream fair round-robin + batch coalescing)
//
// It acquires AIMD rate-limit tokens and pipelined RPC slots BEFORE popping & wrapping batches,
// maximizing batch fill ratio, minimizing interactive latency, and eliminating premature ARQ retries.
type Batcher struct {
	cfg     BatcherConfig
	limiter *TokenBucket

	batchIntervalNs atomic.Int64
	curMaxChunk     atomic.Int32
	curMaxInflight  atomic.Int32
	hybridEnabled   atomic.Bool
	hybridThresh    atomic.Int32
	lastShrinkNs    atomic.Int64
	reliable        atomic.Pointer[ReliableLink]

	inflightMu   sync.Mutex
	inflightCond *sync.Cond
	inflightCur  int

	mu           sync.Mutex
	rawPrioQueue []rawPrioItem
	prioQueue    []proto.Frame
	streams      map[uint32]*streamQueue
	sparseOrder  []uint32
	bulkOrder    []uint32
	bulkBytes    int
	queuedBytes  int
	notifyCh     chan struct{}
}

// NewBatcher creates a high-throughput fair-queued per-call-pair Batcher.
func NewBatcher(cfg BatcherConfig) *Batcher {
	if cfg.BatchInterval <= 0 {
		cfg.BatchInterval = 10 * time.Millisecond
	}
	if cfg.MaxChunkBytes < 512 {
		cfg.MaxChunkBytes = 16384
	}
	if cfg.MaxPPS <= 0 {
		cfg.MaxPPS = 20.0
	}
	if cfg.MaxInflight <= 0 {
		cfg.MaxInflight = 6
	}
	if cfg.MaxInflight > 16 {
		cfg.MaxInflight = 16
	}
	if cfg.HybridThresholdBytes <= 0 {
		cfg.HybridThresholdBytes = 96 * 1024
	}
	if cfg.HybridMaxBlockBytes <= 0 {
		cfg.HybridMaxBlockBytes = 512 * 1024
	}
	b := &Batcher{
		cfg:      cfg,
		limiter:  NewTokenBucket(cfg.MaxPPS),
		streams:  make(map[uint32]*streamQueue),
		notifyCh: make(chan struct{}, 1),
	}
	b.inflightCond = sync.NewCond(&b.inflightMu)
	b.batchIntervalNs.Store(int64(cfg.BatchInterval))
	b.curMaxChunk.Store(int32(cfg.MaxChunkBytes))
	b.curMaxInflight.Store(int32(cfg.MaxInflight))
	b.hybridEnabled.Store(cfg.HybridEnabled)
	b.hybridThresh.Store(int32(cfg.HybridThresholdBytes))
	if cfg.Reliable != nil {
		b.reliable.Store(cfg.Reliable)
	}
	return b
}

// ApplyTuning dynamically updates runtime batching, chunk size, PPS ceiling, pipelining, and hybrid downlink settings
// (invoked on the server upon receiving a v2 FrameHello from the client).
func (b *Batcher) ApplyTuning(
	batchInterval time.Duration,
	maxChunkBytes int,
	maxPPS float64,
	maxInflight int,
	hybridEnabled bool,
	hybridThresholdBytes int,
) {
	if batchInterval >= 2*time.Millisecond && batchInterval <= 200*time.Millisecond {
		b.batchIntervalNs.Store(int64(batchInterval))
	}
	if maxChunkBytes >= 512 && maxChunkBytes <= 61440 {
		b.curMaxChunk.Store(int32(maxChunkBytes))
	}
	if maxPPS >= 1.0 && maxPPS <= 100.0 {
		b.limiter.SetRate(maxPPS)
	}
	if maxInflight >= 1 && maxInflight <= 16 {
		b.curMaxInflight.Store(int32(maxInflight))
		b.inflightMu.Lock()
		b.inflightCond.Broadcast()
		b.inflightMu.Unlock()
	}
	b.hybridEnabled.Store(hybridEnabled)
	if hybridThresholdBytes >= 16*1024 {
		b.hybridThresh.Store(int32(hybridThresholdBytes))
	}
	b.wake()
}

// SetReliable dynamically attaches (or clears) a cluster-level ReliableLink (used by ServerPool upon v2 handshake).
func (b *Batcher) SetReliable(r *ReliableLink) {
	b.reliable.Store(r)
}

func (b *Batcher) getReliable() *ReliableLink {
	return b.reliable.Load()
}

// CurrentMaxChunk returns the active maximum signaling chunk size in bytes.
func (b *Batcher) CurrentMaxChunk() int {
	return int(b.curMaxChunk.Load())
}

// MaxPlainFramePayload returns the recommended single FrameData payload cap.
// Capping individual data frames at 4096B (0.3% framing overhead) lets Batcher pack 4-6 frames into a single
// 16-24KB signaling RPC AND guarantees lossless repacking if Telegram ever requests a smaller chunk size.
func (b *Batcher) MaxPlainFramePayload() int {
	overhead := 64
	if b.cfg.Box != nil {
		overhead = b.cfg.Box.Overhead()
	}
	avail := int(b.curMaxChunk.Load()) - overhead - proto.ReliableHeaderSize - proto.FrameHeaderSize - 16
	if avail > 4096 {
		avail = 4096
	}
	if avail < 256 {
		avail = 256
	}
	return avail
}

func (b *Batcher) wake() {
	select {
	case b.notifyCh <- struct{}{}:
	default:
	}
}

// EnqueueRawPriority queues an already-wrapped ARQ v2 packet (retransmit or pure ACK) at Tier 0 (highest priority).
func (b *Batcher) EnqueueRawPriority(pkt []byte, isRetransmit bool) {
	if len(pkt) == 0 {
		return
	}
	b.mu.Lock()
	// Bound pure-ACK queue growth (keep latest ACK only)
	if !isRetransmit {
		filtered := b.rawPrioQueue[:0]
		for _, it := range b.rawPrioQueue {
			if it.isRetransmit {
				filtered = append(filtered, it)
			}
		}
		b.rawPrioQueue = filtered
	}
	if len(b.rawPrioQueue) < 128 {
		b.rawPrioQueue = append(b.rawPrioQueue, rawPrioItem{pkt: pkt, isRetransmit: isRetransmit})
	}
	b.mu.Unlock()
	b.wake()
}

// Enqueue places a frame into the appropriate FQ-CoDel tier and wakes the flush loop when urgent or full.
func (b *Batcher) Enqueue(f proto.Frame) {
	ws := f.WireSize()
	now := time.Now()
	urgent := false

	b.mu.Lock()
	wasEmpty := b.isEmptyLocked()
	if f.Type.IsPriority() {
		b.prioQueue = append(b.prioQueue, f)
		urgent = true
	} else {
		sq := b.getOrCreateStreamLocked(f.StreamID, now)
		if now.Sub(sq.windowStart) >= time.Second {
			sq.windowStart = now
			sq.windowBytes = 0
		}
		sq.windowBytes += len(f.Payload)
		sq.frames = append(sq.frames, f)
		sq.queuedBytes += ws

		qualifiesSparse := len(sq.frames) <= 2 &&
			len(f.Payload) <= sparseMaxFramePayload &&
			sq.windowBytes <= sparseWindowBytes

		if !sq.inSparse && !sq.inBulk {
			if qualifiesSparse {
				sq.inSparse = true
				b.sparseOrder = append(b.sparseOrder, sq.sid)
				urgent = true
			} else {
				sq.inBulk = true
				b.bulkOrder = append(b.bulkOrder, sq.sid)
				b.bulkBytes += sq.queuedBytes
			}
		} else if sq.inSparse {
			if !qualifiesSparse {
				// Promote sustained stream from sparse -> bulk preserving strict per-stream FIFO order
				sq.inSparse = false
				b.sparseOrder = removeUint32(b.sparseOrder, sq.sid)
				sq.inBulk = true
				b.bulkOrder = append(b.bulkOrder, sq.sid)
				b.bulkBytes += sq.queuedBytes
			} else {
				urgent = true
			}
		} else {
			// Already in bulkOrder
			b.bulkBytes += ws
		}
	}
	b.queuedBytes += ws
	shouldWake := wasEmpty || urgent || b.queuedBytes >= b.maxBatchPlainBytes()
	b.mu.Unlock()

	if shouldWake {
		b.wake()
	}
}

func (b *Batcher) getOrCreateStreamLocked(sid uint32, now time.Time) *streamQueue {
	if sq, ok := b.streams[sid]; ok {
		return sq
	}
	// Periodically prune idle historical stream trackers to keep map compact
	if len(b.streams) >= 256 {
		for k, st := range b.streams {
			if len(st.frames) == 0 && now.Sub(st.windowStart) > 5*time.Second {
				delete(b.streams, k)
			}
		}
	}
	sq := &streamQueue{
		sid:         sid,
		windowStart: now,
	}
	b.streams[sid] = sq
	return sq
}

func removeUint32(list []uint32, val uint32) []uint32 {
	for i, v := range list {
		if v == val {
			copy(list[i:], list[i+1:])
			return list[:len(list)-1]
		}
	}
	return list
}

func (b *Batcher) isEmptyLocked() bool {
	return len(b.rawPrioQueue) == 0 && len(b.prioQueue) == 0 && len(b.sparseOrder) == 0 && len(b.bulkOrder) == 0
}

func (b *Batcher) hasUrgentLocked() bool {
	return len(b.rawPrioQueue) > 0 || len(b.prioQueue) > 0 || len(b.sparseOrder) > 0
}

func (b *Batcher) hasSendableLocked(allowBulk bool) bool {
	if len(b.rawPrioQueue) > 0 || len(b.prioQueue) > 0 || len(b.sparseOrder) > 0 {
		return true
	}
	return allowBulk && len(b.bulkOrder) > 0
}

// DrainRemaining extracts all unsent mux frames (used on pair failover/redial so zero frames are lost).
func (b *Batcher) DrainRemaining() []proto.Frame {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]proto.Frame, 0, len(b.prioQueue)+len(b.sparseOrder)*2+len(b.bulkOrder)*2)
	out = append(out, b.prioQueue...)
	for _, sid := range b.sparseOrder {
		if sq := b.streams[sid]; sq != nil {
			out = append(out, sq.frames...)
			sq.frames = nil
			sq.queuedBytes = 0
			sq.inSparse = false
		}
	}
	for _, sid := range b.bulkOrder {
		if sq := b.streams[sid]; sq != nil {
			out = append(out, sq.frames...)
			sq.frames = nil
			sq.queuedBytes = 0
			sq.inBulk = false
		}
	}
	b.rawPrioQueue = nil
	b.prioQueue = nil
	b.sparseOrder = nil
	b.bulkOrder = nil
	b.bulkBytes = 0
	b.queuedBytes = 0
	return out
}

func (b *Batcher) maxBatchPlainBytes() int {
	overhead := 32
	if b.cfg.Box != nil {
		overhead = b.cfg.Box.Overhead()
	}
	arqOverhead := 0
	if b.getReliable() != nil {
		arqOverhead = proto.ReliableHeaderSize
	}
	limit := int(b.curMaxChunk.Load()) - overhead - arqOverhead
	if limit < 300 {
		limit = 300
	}
	return limit
}

func (b *Batcher) acquireInflight(ctx context.Context) bool {
	stopWake := context.AfterFunc(ctx, func() {
		b.inflightMu.Lock()
		b.inflightCond.Broadcast()
		b.inflightMu.Unlock()
	})
	defer stopWake()

	b.inflightMu.Lock()
	for b.inflightCur >= int(b.curMaxInflight.Load()) && ctx.Err() == nil {
		b.inflightCond.Wait()
	}
	if ctx.Err() != nil {
		b.inflightMu.Unlock()
		return false
	}
	b.inflightCur++
	b.inflightMu.Unlock()
	return true
}

func (b *Batcher) releaseInflight() {
	b.inflightMu.Lock()
	if b.inflightCur > 0 {
		b.inflightCur--
	}
	b.inflightCond.Signal()
	b.inflightMu.Unlock()
}

func (b *Batcher) shrinkChunkOnce(failedCipherLen int) {
	nowNs := time.Now().UnixNano()
	prevNs := b.lastShrinkNs.Load()
	if nowNs-prevNs < int64(250*time.Millisecond) {
		return
	}
	if !b.lastShrinkNs.CompareAndSwap(prevNs, nowNs) {
		return
	}
	cur := int(b.curMaxChunk.Load())
	if cur <= 4096 {
		return
	}
	next := cur / 2
	if failedCipherLen > 0 && failedCipherLen-1024 < next {
		next = failedCipherLen - 1024
	}
	if next < 4096 {
		next = 4096
	}
	b.curMaxChunk.Store(int32(next))
}

// Run executes the FQ-CoDel batching, encryption, and pipelined concurrent SendSignaling loop.
func (b *Batcher) Run(ctx context.Context) error {
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	hybridSem := make(chan struct{}, 2)
	var workersWG sync.WaitGroup
	var hybridWG sync.WaitGroup

	fatalCh := make(chan error, 1)
	reportFatal := func(err error) {
		select {
		case fatalCh <- err:
		default:
		}
		cancelRun()
	}
	var consecutiveErrs atomic.Int32

	defer func() {
		cancelRun()
		b.inflightMu.Lock()
		b.inflightCond.Broadcast()
		b.inflightMu.Unlock()
		workersWG.Wait()
		hybridWG.Wait()
	}()

	checkFatal := func() (error, bool) {
		select {
		case err := <-fatalCh:
			return err, true
		case <-runCtx.Done():
			select {
			case err := <-fatalCh:
				return err, true
			default:
				return runCtx.Err(), true
			}
		default:
			return nil, false
		}
	}

	launchSend := func(plainEnvelope []byte, pktSeq uint32, origFrames []proto.Frame, rawItem *rawPrioItem) {
		// Stamp freshest piggybacked ACK right before sealing!
		rel := b.getReliable()
		if rel != nil && rawItem != nil {
			plainEnvelope = rel.RefreshAckHeader(plainEnvelope)
		}

		wire := plainEnvelope
		if b.cfg.Box != nil {
			var err error
			wire, err = b.cfg.Box.SealPacket(plainEnvelope)
			if err != nil {
				b.releaseInflight()
				reportFatal(err)
				return
			}
		}

		workersWG.Add(1)
		go func(pkt []byte, seq uint32, frames []proto.Frame, ri *rawPrioItem) {
			defer func() {
				b.releaseInflight()
				workersWG.Done()
			}()

			err := b.cfg.SendSignaling(runCtx, pkt)
			if err == nil {
				consecutiveErrs.Store(0)
				b.limiter.RecordSuccess()
				return
			}
			if runCtx.Err() != nil {
				if len(frames) > 0 && b.getReliable() == nil {
					b.requeueFront(frames)
				}
				return
			}

			action := SendErrFatal
			var waitDur time.Duration
			if b.cfg.ClassifySendError != nil {
				action, waitDur = b.cfg.ClassifySendError(err)
			}

			switch action {
			case SendErrThrottle:
				consecutiveErrs.Store(0)
				b.limiter.Backoff(waitDur)
				if len(frames) > 0 && b.getReliable() == nil {
					b.requeueFront(frames)
				} else if ri != nil && ri.isRetransmit {
					b.EnqueueRawPriority(ri.pkt, true)
				}
			case SendErrChunkTooLarge:
				b.shrinkChunkOnce(len(pkt))
				curRel := b.getReliable()
				if curRel != nil && seq != 0 {
					// Replace oversized ARQ packet with a tiny 18B no-op so rcvNext advances cleanly,
					// and re-enqueue all original frames so they repack under the new smaller curMaxChunk!
					if oldBody, noopPkt, ok := curRel.ReplaceWithNoop(seq); ok {
						b.EnqueueRawPriority(noopPkt, true)
						if len(frames) > 0 {
							b.requeueFront(frames)
						} else if len(oldBody) > 0 {
							if decoded, derr := proto.DecodeBatch(oldBody); derr == nil && len(decoded) > 0 {
								b.requeueFront(decoded)
							}
						}
					}
				} else if len(frames) > 0 {
					b.requeueFront(frames)
				}
			case SendErrTransient:
				if len(frames) > 0 && b.getReliable() == nil {
					b.requeueFront(frames)
				}
				if consecutiveErrs.Add(1) >= 3 {
					reportFatal(err)
				}
			default: // SendErrFatal
				if len(frames) > 0 && b.getReliable() == nil {
					b.requeueFront(frames)
				}
				reportFatal(err)
			}
		}(wire, pktSeq, origFrames, rawItem)
	}

	for {
		if err, done := checkFatal(); done {
			return err
		}

		b.mu.Lock()
		empty := b.isEmptyLocked()
		urgent := b.hasUrgentLocked()
		full := b.queuedBytes >= b.maxBatchPlainBytes()
		b.mu.Unlock()

		if empty {
			select {
			case err := <-fatalCh:
				return err
			case <-runCtx.Done():
				if err, done := checkFatal(); done {
					return err
				}
				return runCtx.Err()
			case <-b.notifyCh:
			}
			b.mu.Lock()
			urgent = b.hasUrgentLocked()
			full = b.queuedBytes >= b.maxBatchPlainBytes()
			b.mu.Unlock()
		}

		// Smart Coalescing: NEVER delay urgent (ARQ/control/DNS/sparse interactive) or already-full batches!
		// Only wait BatchInterval when coalescing partial bulk chunks — AND wake immediately if full or urgent!
		interval := time.Duration(b.batchIntervalNs.Load())
		if !urgent && !full && interval > 0 {
			timer := time.NewTimer(interval)
			deadline := time.Now().Add(interval)
			for {
				b.mu.Lock()
				readyNow := b.hasUrgentLocked() || b.queuedBytes >= b.maxBatchPlainBytes()
				b.mu.Unlock()
				if readyNow || !time.Now().Before(deadline) {
					break
				}
				select {
				case err := <-fatalCh:
					timer.Stop()
					return err
				case <-runCtx.Done():
					timer.Stop()
					if err, done := checkFatal(); done {
						return err
					}
					return runCtx.Err()
				case <-timer.C:
					goto flushLoop
				case <-b.notifyCh:
				}
			}
			timer.Stop()
		}

	flushLoop:
		for {
			if err, done := checkFatal(); done {
				return err
			}

			// 1. Non-blocking async HybridFileDownlink for huge bulk bursts (never freezes signaling!)
			if b.shouldFlushHybrid() {
				select {
				case hybridSem <- struct{}{}:
					blockFrames := b.popHybridBulkBlock()
					if len(blockFrames) > 0 {
						hybridWG.Add(1)
						go func(bf []proto.Frame) {
							defer func() {
								<-hybridSem
								hybridWG.Done()
							}()
							if err := b.uploadHybridBlock(runCtx, bf); err != nil {
								// Fallback seamlessly to signaling on hybrid upload failure!
								b.requeueBulkFront(bf)
							}
						}(blockFrames)
						continue
					}
					<-hybridSem
				default:
				}
			}

			allowBulk := b.getReliable() == nil || !b.getReliable().Backpressured()
			b.mu.Lock()
			canSend := b.hasSendableLocked(allowBulk)
			hasBlockedBulk := !allowBulk && len(b.bulkOrder) > 0
			b.mu.Unlock()

			if !canSend {
				if hasBlockedBulk {
					timer := time.NewTimer(20 * time.Millisecond)
					select {
					case <-runCtx.Done():
						timer.Stop()
					case <-b.notifyCh:
						timer.Stop()
					case <-timer.C:
					}
				}
				break
			}

			// 2. Acquire AIMD rate-limiter token & pipelined RPC slot BEFORE popping and calling WrapOutgoing!
			//    While waiting here, incoming TCP frames continue coalescing into a full 16-24KB batch
			//    and urgent interactive pings automatically jump to the head of the queue!
			if err := b.limiter.Wait(runCtx); err != nil {
				if err, done := checkFatal(); done {
					return err
				}
				return err
			}
			if !b.acquireInflight(runCtx) {
				if err, done := checkFatal(); done {
					return err
				}
				return runCtx.Err()
			}

			// 3. NOW pop the highest-priority freshest packet right at wire-departure time!
			if ri, ok := b.popRawPrio(); ok {
				var seq uint32
				if parsed, isV2, perr := proto.DecodeReliablePacket(ri.pkt); perr == nil && isV2 {
					seq = parsed.PktSeq
				}
				launchSend(ri.pkt, seq, nil, &ri)
				continue
			}

			allowBulk = b.getReliable() == nil || !b.getReliable().Backpressured()
			batch := b.popNextBatch(b.maxBatchPlainBytes(), allowBulk)
			if len(batch) == 0 {
				b.releaseInflight()
				break
			}

			plain := proto.EncodeBatch(batch)
			envelope := plain
			var pktSeq uint32
			if rel := b.getReliable(); rel != nil {
				envelope = rel.WrapOutgoing(plain)
				if parsed, isV2, perr := proto.DecodeReliablePacket(envelope); perr == nil && isV2 {
					pktSeq = parsed.PktSeq
				}
			}
			launchSend(envelope, pktSeq, batch, nil)
		}
	}
}

func (b *Batcher) popRawPrio() (rawPrioItem, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.rawPrioQueue) == 0 {
		return rawPrioItem{}, false
	}
	it := b.rawPrioQueue[0]
	b.rawPrioQueue = b.rawPrioQueue[1:]
	return it, true
}

func (b *Batcher) shouldFlushHybrid() bool {
	if !b.hybridEnabled.Load() || b.cfg.HybridUpload == nil || b.cfg.Box == nil {
		return false
	}
	thresh := int(b.hybridThresh.Load())
	b.mu.Lock()
	ok := b.bulkBytes >= thresh
	b.mu.Unlock()
	return ok
}

func (b *Batcher) popHybridBulkBlock() []proto.Frame {
	b.mu.Lock()
	defer b.mu.Unlock()
	var blockFrames []proto.Frame
	total := 0
	for len(b.bulkOrder) > 0 {
		sid := b.bulkOrder[0]
		sq := b.streams[sid]
		if sq == nil || len(sq.frames) == 0 {
			if sq != nil {
				sq.inBulk = false
			}
			b.bulkOrder = b.bulkOrder[1:]
			continue
		}
		f := sq.frames[0]
		ws := f.WireSize()
		if len(blockFrames) > 0 && total+ws > b.cfg.HybridMaxBlockBytes {
			break
		}
		blockFrames = append(blockFrames, f)
		sq.frames = sq.frames[1:]
		sq.queuedBytes -= ws
		if sq.queuedBytes < 0 {
			sq.queuedBytes = 0
		}
		if len(sq.frames) == 0 {
			sq.inBulk = false
			b.bulkOrder = b.bulkOrder[1:]
		} else {
			// Rotate stream to back for fairness across concurrent downloads
			b.bulkOrder = append(b.bulkOrder[1:], sid)
		}
		total += ws
		b.bulkBytes -= ws
		b.queuedBytes -= ws
	}
	if b.bulkBytes < 0 {
		b.bulkBytes = 0
	}
	if b.queuedBytes < 0 {
		b.queuedBytes = 0
	}
	return blockFrames
}

func (b *Batcher) uploadHybridBlock(ctx context.Context, blockFrames []proto.Frame) error {
	plain := proto.EncodeBatch(blockFrames)
	cipherBlob, nonce, err := b.cfg.Box.SealFileBlock(plain)
	if err != nil {
		return err
	}
	ref, err := b.cfg.HybridUpload(ctx, cipherBlob, nonce)
	if err != nil {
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

// popNextBatch packs up to maxBytes across Tier 1 (control/DNS) -> Tier 2 (sparse interactive RR) -> Tier 3 (bulk fair RR).
func (b *Batcher) popNextBatch(maxBytes int, allowBulk bool) []proto.Frame {
	b.mu.Lock()
	defer b.mu.Unlock()

	var batch []proto.Frame
	used := 0

	// Tier 1: Control frames & DNS UDP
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

	// Tier 2: Sparse interactive streams (Telegram keepalives/chats, TLS handshakes, SSH) in fair RR
	for len(b.sparseOrder) > 0 {
		sid := b.sparseOrder[0]
		sq := b.streams[sid]
		if sq == nil || len(sq.frames) == 0 {
			if sq != nil {
				sq.inSparse = false
			}
			b.sparseOrder = b.sparseOrder[1:]
			continue
		}
		f := sq.frames[0]
		ws := f.WireSize()
		if len(batch) > 0 && used+ws > maxBytes {
			break
		}
		batch = append(batch, f)
		sq.frames = sq.frames[1:]
		sq.queuedBytes -= ws
		if sq.queuedBytes < 0 {
			sq.queuedBytes = 0
		}
		if len(sq.frames) == 0 {
			sq.inSparse = false
			b.sparseOrder = b.sparseOrder[1:]
		} else {
			b.sparseOrder = append(b.sparseOrder[1:], sid)
		}
		used += ws
		b.queuedBytes -= ws
	}

	// Tier 3: Per-stream Fair Round-Robin for bulk data chunks (photo uploads / file downloads)
	if allowBulk {
		for len(b.bulkOrder) > 0 {
			sid := b.bulkOrder[0]
			sq := b.streams[sid]
			if sq == nil || len(sq.frames) == 0 {
				if sq != nil {
					sq.inBulk = false
				}
				b.bulkOrder = b.bulkOrder[1:]
				continue
			}
			f := sq.frames[0]
			ws := f.WireSize()
			if len(batch) > 0 && used+ws > maxBytes {
				break
			}
			batch = append(batch, f)
			sq.frames = sq.frames[1:]
			sq.queuedBytes -= ws
			if sq.queuedBytes < 0 {
				sq.queuedBytes = 0
			}
			if len(sq.frames) == 0 {
				sq.inBulk = false
				b.bulkOrder = b.bulkOrder[1:]
			} else {
				// Rotate stream to back so no single stream hogs consecutive chunks!
				b.bulkOrder = append(b.bulkOrder[1:], sid)
			}
			used += ws
			b.bulkBytes -= ws
			b.queuedBytes -= ws
		}
	}

	if b.bulkBytes < 0 {
		b.bulkBytes = 0
	}
	if b.queuedBytes < 0 {
		b.queuedBytes = 0
	}
	return batch
}

func (b *Batcher) requeueFront(frames []proto.Frame) {
	if len(frames) == 0 {
		return
	}
	now := time.Now()
	b.mu.Lock()
	var prio []proto.Frame
	var data []proto.Frame
	for _, f := range frames {
		if f.Type.IsPriority() {
			prio = append(prio, f)
			b.queuedBytes += f.WireSize()
		} else {
			data = append(data, f)
		}
	}
	if len(prio) > 0 {
		b.prioQueue = append(prio, b.prioQueue...)
	}
	// Prepend data frames per stream preserving strict FIFO order
	for i := len(data) - 1; i >= 0; i-- {
		f := data[i]
		ws := f.WireSize()
		sq := b.getOrCreateStreamLocked(f.StreamID, now)
		sq.frames = append([]proto.Frame{f}, sq.frames...)
		sq.queuedBytes += ws
		b.queuedBytes += ws
		if sq.inBulk {
			b.bulkBytes += ws
		} else if !sq.inSparse {
			sq.inBulk = true
			b.bulkOrder = append([]uint32{sq.sid}, b.bulkOrder...)
			b.bulkBytes += sq.queuedBytes
		}
	}
	b.mu.Unlock()
	b.wake()
}

func (b *Batcher) requeueBulkFront(frames []proto.Frame) {
	b.requeueFront(frames)
}
