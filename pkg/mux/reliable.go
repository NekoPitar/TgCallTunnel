package mux

import (
	"context"
	"encoding/binary"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"tgcalltunnel/pkg/proto"
)

const (
	reliableMaxInflight  = 256
	reliableSoftInflight = 192
	reliableMaxRetries   = 45
	delayedAckThreshold  = 4
	delayedAckInterval   = 40 * time.Millisecond
	fastRetransmitSacks  = 3
)

type inflightPkt struct {
	seq        uint32
	body       []byte
	firstSent  time.Time
	lastSent   time.Time
	retries    int
	sacksAfter int
}

// ReliableDiag summarizes ARQ link health for periodic diagnostic logs.
type ReliableDiag struct {
	NextSendSeq   uint32
	HighestAcked  uint32
	Inflight      int
	Backpressured bool
	Retransmits   int64
	Duplicates    int64
	Expired       int64
	RcvNext       uint32
	SackMask      uint64
	FarCount      int
	SrttMs        int64
}

// ReliableLink implements a lightweight cluster-level ARQ (SACK + Fast Retransmit + adaptive RTO)
// over unreliable / out-of-order Telegram call signaling updates.
//
// Because ReliableLink is scoped to a cluster (not a single call), any packet lost due to
// ephemeral update drops, pipelined out-of-order RPCs, or mid-stream call redials is
// transparently recovered without stalling or resetting TCP streams.
type ReliableLink struct {
	sendRaw  func(packet []byte, isRetransmit bool) error
	onExpire func(seq uint32, retries int)

	mu           sync.Mutex
	nextSendSeq  uint32
	inflight     map[uint32]*inflightPkt
	highestAcked uint32
	srtt         time.Duration

	// Receive tracking (for cumulative ACK + 64-bit SACK + deduplication)
	rcvNext        uint32
	sackMask       uint64
	farReceived    map[uint32]struct{}
	ackPending     bool
	unackedRxCount int
	oldestUnacked  time.Time

	// Telemetry
	Retransmits atomic.Int64
	Duplicates  atomic.Int64
	Expired     atomic.Int64
}

// NewReliableLink creates a cluster-level ARQ link.
// sendRaw transmits an encoded v2 ReliablePacket (for retransmissions or delayed pure ACKs).
func NewReliableLink(sendRaw func(packet []byte, isRetransmit bool) error) *ReliableLink {
	return &ReliableLink{
		sendRaw:     sendRaw,
		nextSendSeq: 1,
		inflight:    make(map[uint32]*inflightPkt),
		srtt:        350 * time.Millisecond,
		farReceived: make(map[uint32]struct{}),
	}
}

// SetOnExpire registers an optional diagnostic callback invoked if an unacked packet ever exhausts all retries.
func (r *ReliableLink) SetOnExpire(fn func(seq uint32, retries int)) {
	r.mu.Lock()
	r.onExpire = fn
	r.mu.Unlock()
}

// SetSendRaw updates the raw packet sender callback (useful during Engine/Pool initialization).
func (r *ReliableLink) SetSendRaw(fn func(packet []byte, isRetransmit bool) error) {
	r.mu.Lock()
	r.sendRaw = fn
	r.mu.Unlock()
}

// Backpressured reports whether too many unacknowledged packets are currently in flight,
// signalling bulk senders to briefly yield to retransmissions and control frames.
func (r *ReliableLink) Backpressured() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inflight) >= reliableSoftInflight
}

// InflightCount returns the number of currently unacknowledged outgoing batches.
func (r *ReliableLink) InflightCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.inflight)
}

// SmoothedRTT returns the current EWMA RTT estimate from ARQ acknowledgements.
func (r *ReliableLink) SmoothedRTT() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.srtt
}

// WrapOutgoing assigns a monotonic pktSeq to an encoded batch body, tracks it in inflight
// for ARQ recovery, piggybacks the freshest ACK/SACK state, and returns the v2 envelope bytes.
func (r *ReliableLink) WrapOutgoing(body []byte) []byte {
	now := time.Now()
	bodyCopy := make([]byte, len(body))
	copy(bodyCopy, body)

	r.mu.Lock()
	seq := r.nextSendSeq
	r.nextSendSeq++
	if r.nextSendSeq == 0 {
		r.nextSendSeq = 1
	}

	// Hard cap inflight map to avoid unbounded memory if peer vanishes for a long time.
	if len(r.inflight) >= reliableMaxInflight {
		var oldestSeq uint32
		var oldestTime time.Time
		for s, p := range r.inflight {
			if oldestSeq == 0 || p.firstSent.Before(oldestTime) {
				oldestSeq = s
				oldestTime = p.firstSent
			}
		}
		if oldestSeq != 0 {
			delete(r.inflight, oldestSeq)
		}
	}

	r.inflight[seq] = &inflightPkt{
		seq:       seq,
		body:      bodyCopy,
		firstSent: now,
		lastSent:  now,
	}

	ackSeq := r.rcvNext
	sackMask := r.sackMask
	r.ackPending = false
	r.unackedRxCount = 0
	r.mu.Unlock()

	return proto.EncodeReliablePacket(proto.ReliablePacket{
		Flags:    proto.ReliableFlagHasData,
		PktSeq:   seq,
		AckSeq:   ackSeq,
		SackMask: sackMask,
		Body:     bodyCopy,
	})
}

// RefreshAckHeader updates the piggybacked (ackSeq, sackMask) fields inside an already-encoded
// v2 packet right before encryption & transmission.
func (r *ReliableLink) RefreshAckHeader(pkt []byte) []byte {
	if len(pkt) < proto.ReliableHeaderSize || pkt[0] != proto.ReliableMagic {
		return pkt
	}
	r.mu.Lock()
	ackSeq := r.rcvNext
	sackMask := r.sackMask
	r.ackPending = false
	r.unackedRxCount = 0
	r.mu.Unlock()

	out := make([]byte, len(pkt))
	copy(out, pkt)
	binary.BigEndian.PutUint32(out[6:10], ackSeq)
	binary.BigEndian.PutUint64(out[10:18], sackMask)
	return out
}

// AcceptIncoming processes an incoming v2 ReliablePacket:
//  1. Applies its piggybacked (AckSeq, SackMask) to our outgoing inflight window (triggering Fast Retransmit if needed).
//  2. Deduplicates PktSeq and advances our receive cumulative ACK / SACK bitmap.
//
// Returns isNewData=true when pkt contains non-duplicate frames that should be dispatched to mux.Engine.
func (r *ReliableLink) AcceptIncoming(pkt proto.ReliablePacket) (isNewData bool) {
	now := time.Now()
	var fastRetransmits [][]byte
	var immediateAck []byte
	var sendFn func([]byte, bool) error

	r.mu.Lock()
	sendFn = r.sendRaw

	// 1. Process incoming ACK + SACK
	fastRetransmits = r.processAckLocked(pkt.AckSeq, pkt.SackMask, now)

	// 2. Process incoming sequence number if this packet carries data
	if pkt.PktSeq != 0 && (pkt.Flags&proto.ReliableFlagAckOnly) == 0 {
		if r.markReceivedLocked(pkt.PktSeq) {
			isNewData = true
		} else {
			r.Duplicates.Add(1)
		}

		// Schedule ACK (even for duplicates so peer learns we already have it!)
		if !r.ackPending {
			r.ackPending = true
			r.oldestUnacked = now
		}
		r.unackedRxCount++
		if r.unackedRxCount >= delayedAckThreshold {
			immediateAck = r.buildAckOnlyLocked()
		}
	}
	r.mu.Unlock()

	if sendFn != nil {
		for _, re := range fastRetransmits {
			_ = sendFn(re, true)
		}
		if immediateAck != nil {
			_ = sendFn(immediateAck, false)
		}
	}
	return isNewData
}

func (r *ReliableLink) processAckLocked(ackSeq uint32, sackMask uint64, now time.Time) [][]byte {
	if len(r.inflight) == 0 {
		return nil
	}

	updateRTT := func(p *inflightPkt) {
		if p.retries == 0 {
			sample := now.Sub(p.firstSent)
			if sample > 5*time.Millisecond && sample < 10*time.Second {
				r.srtt = (r.srtt*4 + sample) / 5
			}
		}
	}

	highest := ackSeq
	for seq, p := range r.inflight {
		if seq <= ackSeq {
			updateRTT(p)
			delete(r.inflight, seq)
		}
	}
	if sackMask != 0 {
		for i := uint32(0); i < 64; i++ {
			if (sackMask & (uint64(1) << i)) != 0 {
				s := ackSeq + 1 + i
				if s > highest {
					highest = s
				}
				if p, ok := r.inflight[s]; ok {
					updateRTT(p)
					delete(r.inflight, s)
				}
			}
		}
	}

	if highest <= r.highestAcked {
		return nil
	}
	r.highestAcked = highest

	// Fast Retransmit for packets left behind by >= fastRetransmitSacks higher acknowledged packets
	cooldown := r.srtt / 2
	if cooldown < 120*time.Millisecond {
		cooldown = 120 * time.Millisecond
	}

	var candidates []*inflightPkt
	for _, p := range r.inflight {
		if p.seq < highest {
			p.sacksAfter++
			if p.sacksAfter >= fastRetransmitSacks && now.Sub(p.lastSent) >= cooldown {
				candidates = append(candidates, p)
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].seq < candidates[j].seq })
	if len(candidates) > 4 {
		candidates = candidates[:4]
	}

	out := make([][]byte, 0, len(candidates))
	for _, p := range candidates {
		p.lastSent = now
		p.retries++
		p.sacksAfter = 0
		r.Retransmits.Add(1)
		out = append(out, proto.EncodeReliablePacket(proto.ReliablePacket{
			Flags:    proto.ReliableFlagHasData,
			PktSeq:   p.seq,
			AckSeq:   r.rcvNext,
			SackMask: r.sackMask,
			Body:     p.body,
		}))
	}
	if len(out) > 0 {
		r.ackPending = false
		r.unackedRxCount = 0
	}
	return out
}

func (r *ReliableLink) markReceivedLocked(seq uint32) bool {
	if seq <= r.rcvNext {
		return false // duplicate
	}
	diff := seq - r.rcvNext
	if diff == 1 {
		r.rcvNext++
		// Shift out bit 0 (the slot just filled by seq == rcvNext) BEFORE collapsing subsequent SACK bits!
		r.sackMask >>= 1
		for (r.sackMask & 1) != 0 {
			r.rcvNext++
			r.sackMask >>= 1
		}
		r.promoteFarReceivedLocked()
		return true
	}

	bit := diff - 1 // >= 1; bit i corresponds to (rcvNext + 1 + i)
	if bit < 64 {
		mask := uint64(1) << bit
		if (r.sackMask & mask) != 0 {
			return false // duplicate
		}
		r.sackMask |= mask
		return true
	}

	// Far ahead (> 64 packets out of order): track in overflow set for deduplication
	if _, dup := r.farReceived[seq]; dup {
		return false
	}
	if len(r.farReceived) < 1024 {
		r.farReceived[seq] = struct{}{}
	}
	return true
}

func (r *ReliableLink) promoteFarReceivedLocked() {
	if len(r.farReceived) == 0 {
		return
	}
	for {
		progressed := false
		for seq := range r.farReceived {
			if seq <= r.rcvNext {
				delete(r.farReceived, seq)
				continue
			}
			diff := seq - r.rcvNext
			if diff == 1 {
				delete(r.farReceived, seq)
				r.rcvNext++
				r.sackMask >>= 1
				for (r.sackMask & 1) != 0 {
					r.rcvNext++
					r.sackMask >>= 1
				}
				progressed = true
			} else if diff-1 < 64 {
				delete(r.farReceived, seq)
				r.sackMask |= uint64(1) << (diff - 1)
			}
		}
		if !progressed {
			break
		}
	}
}

// ReplaceWithNoop replaces an oversized inflight packet's body with an empty no-op payload so
// rcvNext still advances cleanly on the peer while the caller re-packs the original frames into
// smaller chunks after SendErrChunkTooLarge.
func (r *ReliableLink) ReplaceWithNoop(seq uint32) (oldBody []byte, noopPkt []byte, ok bool) {
	now := time.Now()
	r.mu.Lock()
	p, exists := r.inflight[seq]
	if !exists {
		r.mu.Unlock()
		return nil, nil, false
	}
	oldBody = p.body
	p.body = nil
	p.lastSent = now
	p.sacksAfter = 0
	noopPkt = proto.EncodeReliablePacket(proto.ReliablePacket{
		Flags:    proto.ReliableFlagHasData,
		PktSeq:   p.seq,
		AckSeq:   r.rcvNext,
		SackMask: r.sackMask,
		Body:     nil,
	})
	r.mu.Unlock()
	return oldBody, noopPkt, true
}

// TriggerImmediateRetransmit immediately re-dispatches unacknowledged inflight packets (up to 8 oldest)
// onto a newly established / redialed call without waiting for RTO expiry.
func (r *ReliableLink) TriggerImmediateRetransmit() {
	now := time.Now()
	r.mu.Lock()
	sendFn := r.sendRaw
	if sendFn == nil || len(r.inflight) == 0 {
		r.mu.Unlock()
		return
	}
	due := make([]*inflightPkt, 0, len(r.inflight))
	for _, p := range r.inflight {
		due = append(due, p)
	}
	sort.Slice(due, func(i, j int) bool { return due[i].seq < due[j].seq })
	if len(due) > 8 {
		due = due[:8]
	}
	pkts := make([][]byte, 0, len(due))
	for _, p := range due {
		p.lastSent = now
		p.sacksAfter = 0
		r.Retransmits.Add(1)
		pkts = append(pkts, proto.EncodeReliablePacket(proto.ReliablePacket{
			Flags:    proto.ReliableFlagHasData,
			PktSeq:   p.seq,
			AckSeq:   r.rcvNext,
			SackMask: r.sackMask,
			Body:     p.body,
		}))
	}
	r.ackPending = false
	r.unackedRxCount = 0
	r.mu.Unlock()

	for _, pkt := range pkts {
		_ = sendFn(pkt, true)
	}
}

// StateSnapshot returns internal ARQ tracking state (useful for diagnostics and unit tests).
func (r *ReliableLink) StateSnapshot() (rcvNext uint32, sackMask uint64, inflight int, farCount int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rcvNext, r.sackMask, len(r.inflight), len(r.farReceived)
}

// Diagnostics returns a full ARQ state snapshot for periodic diagnostic logs.
func (r *ReliableLink) Diagnostics() ReliableDiag {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReliableDiag{
		NextSendSeq:   r.nextSendSeq,
		HighestAcked:  r.highestAcked,
		Inflight:      len(r.inflight),
		Backpressured: len(r.inflight) >= reliableSoftInflight,
		Retransmits:   r.Retransmits.Load(),
		Duplicates:    r.Duplicates.Load(),
		Expired:       r.Expired.Load(),
		RcvNext:       r.rcvNext,
		SackMask:      r.sackMask,
		FarCount:      len(r.farReceived),
		SrttMs:        r.srtt.Milliseconds(),
	}
}

func (r *ReliableLink) buildAckOnlyLocked() []byte {
	r.ackPending = false
	r.unackedRxCount = 0
	return proto.EncodeReliablePacket(proto.ReliablePacket{
		Flags:    proto.ReliableFlagAckOnly,
		PktSeq:   0,
		AckSeq:   r.rcvNext,
		SackMask: r.sackMask,
	})
}

// Run executes the periodic delayed-ACK and adaptive RTO retransmission loop until ctx ends.
func (r *ReliableLink) Run(ctx context.Context) {
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			r.tick(now)
		}
	}
}

type retxItem struct {
	seq uint32
	pkt []byte
}

func (r *ReliableLink) tick(now time.Time) {
	var toRetransmit []retxItem
	var expiredSeqs []uint32
	var pureAck []byte
	var sendFn func([]byte, bool) error
	var expireFn func(uint32, int)

	r.mu.Lock()
	sendFn = r.sendRaw
	expireFn = r.onExpire

	// Compute adaptive RTO = clamp(2*srtt + 150ms, 450ms, 3000ms)
	baseRTO := r.srtt*2 + 150*time.Millisecond
	if baseRTO < 450*time.Millisecond {
		baseRTO = 450 * time.Millisecond
	}
	if baseRTO > 3000*time.Millisecond {
		baseRTO = 3000 * time.Millisecond
	}

	var due []*inflightPkt
	for seq, p := range r.inflight {
		if p.retries >= reliableMaxRetries {
			delete(r.inflight, seq)
			r.Expired.Add(1)
			expiredSeqs = append(expiredSeqs, seq)
			continue
		}
		shift := p.retries
		if shift > 2 {
			shift = 2
		}
		pktRTO := baseRTO << shift
		if pktRTO > 3500*time.Millisecond {
			pktRTO = 3500 * time.Millisecond
		}
		if now.Sub(p.lastSent) >= pktRTO {
			due = append(due, p)
		}
	}

	if len(due) > 0 {
		sort.Slice(due, func(i, j int) bool { return due[i].seq < due[j].seq })
		if len(due) > 6 {
			due = due[:6]
		}
		toRetransmit = make([]retxItem, 0, len(due))
		for _, p := range due {
			p.lastSent = now
			p.sacksAfter = 0
			toRetransmit = append(toRetransmit, retxItem{
				seq: p.seq,
				pkt: proto.EncodeReliablePacket(proto.ReliablePacket{
					Flags:    proto.ReliableFlagHasData,
					PktSeq:   p.seq,
					AckSeq:   r.rcvNext,
					SackMask: r.sackMask,
					Body:     p.body,
				}),
			})
		}
		r.ackPending = false
		r.unackedRxCount = 0
	} else if r.ackPending && now.Sub(r.oldestUnacked) >= delayedAckInterval {
		pureAck = r.buildAckOnlyLocked()
	}
	r.mu.Unlock()

	if expireFn != nil {
		for _, s := range expiredSeqs {
			expireFn(s, reliableMaxRetries)
		}
	}

	if sendFn == nil {
		return
	}
	var sentSeqs []uint32
	for _, it := range toRetransmit {
		if err := sendFn(it.pkt, true); err == nil {
			r.Retransmits.Add(1)
			sentSeqs = append(sentSeqs, it.seq)
		}
	}
	if len(sentSeqs) > 0 {
		r.mu.Lock()
		for _, s := range sentSeqs {
			if p, ok := r.inflight[s]; ok {
				p.retries++
			}
		}
		r.mu.Unlock()
	}
	if pureAck != nil {
		_ = sendFn(pureAck, false)
	}
}
