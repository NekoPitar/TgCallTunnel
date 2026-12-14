package mux

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"tgcalltunnel/pkg/proto"
)

// Carrier abstracts the underlying pool of Telegram call pairs.
type Carrier interface {
	// SelectPair picks an ACTIVE call pair for a new stream (least-loaded / round-robin)
	// and returns its pairID and recommended max single FrameData payload size.
	SelectPair() (pairID string, maxPayload int, err error)
	// SendFrame queues a frame onto pairID. If pairID is no longer ACTIVE, Carrier
	// fails over to an ACTIVE pair and returns the new actualPairID.
	SendFrame(pairID string, f proto.Frame) (actualPairID string, err error)
}

// Config configures a Multiplexer Engine.
type Config struct {
	IsServer          bool
	Carrier           Carrier
	StreamWindowBytes int
	MaxDataPayload    int
	DialTCP           func(ctx context.Context, addr string) (net.Conn, error)
	DialUDP           func(ctx context.Context, addr string) (net.Conn, error)
	OnFileRef         func(pairID string, ref proto.FileRefPayload)
	Logger            *log.Logger
}

// Engine multiplexes L4 TCP streams and UDP flows across a pool of sticky call pairs.
type Engine struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc

	nextID    atomic.Uint32
	streamWin atomic.Int32

	streamsMu sync.RWMutex
	streams   map[uint32]*Stream

	// Client UDP handler & pending synchronous DNS/UDP exchanges
	udpHandlerMu sync.RWMutex
	udpHandler   func(flowID uint32, srcAddr string, data []byte)
	udpWaitersMu sync.Mutex
	udpWaiters   map[uint32]chan []byte

	// Server UDP NAT table: key = pairID + ":" + flowID + ":" + target
	udpNatMu sync.Mutex
	udpNat   map[string]*udpNatEntry

	// Telemetry
	BytesTx       atomic.Int64
	BytesRx       atomic.Int64
	ActiveStreams atomic.Int32
	TotalStreams  atomic.Int64
	LastRTTMillis atomic.Int64
}

type udpNatEntry struct {
	conn       net.Conn
	flowID     uint32
	targetAddr string
	pairID     atomic.Value // string
	lastUsedNs atomic.Int64
}

// NewEngine creates and starts a Multiplexer Engine.
func NewEngine(parentCtx context.Context, cfg Config) *Engine {
	if cfg.StreamWindowBytes < 64*1024 {
		cfg.StreamWindowBytes = 1024 * 1024
	}
	if cfg.MaxDataPayload < 256 {
		cfg.MaxDataPayload = 3072
	}
	if cfg.MaxDataPayload > 3072 {
		cfg.MaxDataPayload = 3072
	}
	if cfg.DialTCP == nil {
		d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 20 * time.Second}
		cfg.DialTCP = func(ctx context.Context, addr string) (net.Conn, error) {
			c, err := d.DialContext(ctx, "tcp", addr)
			if err == nil {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
				}
			}
			return c, err
		}
	}
	if cfg.DialUDP == nil {
		d := &net.Dialer{Timeout: 8 * time.Second}
		cfg.DialUDP = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "udp", addr)
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	e := &Engine{
		cfg:        cfg,
		ctx:        ctx,
		cancel:     cancel,
		streams:    make(map[uint32]*Stream),
		udpWaiters: make(map[uint32]chan []byte),
		udpNat:     make(map[string]*udpNatEntry),
	}
	e.streamWin.Store(int32(cfg.StreamWindowBytes))
	if cfg.IsServer {
		e.nextID.Store(2) // even stream IDs if server ever initiates
		go e.gcUDPNatLoop()
	} else {
		e.nextID.Store(1) // odd stream IDs for client
	}
	return e
}

// SetStreamWindow dynamically updates the per-stream flow-control window (e.g. from v2 FrameHello).
func (e *Engine) SetStreamWindow(winBytes int) {
	if winBytes < 64*1024 {
		return
	}
	if winBytes > 4*1024*1024 {
		winBytes = 4 * 1024 * 1024
	}
	e.streamWin.Store(int32(winBytes))
}

func (e *Engine) currentStreamWindow() int {
	w := int(e.streamWin.Load())
	if w < 64*1024 {
		return 1024 * 1024
	}
	return w
}

// Close shuts down the multiplexer and resets all open streams.
func (e *Engine) Close() error {
	e.cancel()
	e.streamsMu.Lock()
	list := make([]*Stream, 0, len(e.streams))
	for _, s := range e.streams {
		list = append(list, s)
	}
	e.streams = make(map[uint32]*Stream)
	e.streamsMu.Unlock()

	for _, s := range list {
		s.abortLocal(io.ErrClosedPipe)
	}

	e.udpNatMu.Lock()
	for k, ent := range e.udpNat {
		_ = ent.conn.Close()
		delete(e.udpNat, k)
	}
	e.udpNatMu.Unlock()
	return nil
}

// ActivePairLoad returns how many currently open streams are pinned to pairID.
func (e *Engine) ActivePairLoad(pairID string) int {
	e.streamsMu.RLock()
	defer e.streamsMu.RUnlock()
	count := 0
	for _, s := range e.streams {
		if s.StickyPair() == pairID {
			count++
		}
	}
	return count
}

// DiagSummary returns active stream count, streams currently blocked on sendWin<=0, and buffered out-of-order chunks.
func (e *Engine) DiagSummary() (activeStreams int, winZeroStreams int, oooChunks int) {
	e.streamsMu.RLock()
	list := make([]*Stream, 0, len(e.streams))
	for _, s := range e.streams {
		list = append(list, s)
	}
	e.streamsMu.RUnlock()

	activeStreams = len(list)
	for _, s := range list {
		s.txMu.Lock()
		if s.sendWin <= 0 && !s.txFinSent && !s.closed.Load() {
			winZeroStreams++
		}
		s.txMu.Unlock()

		s.rxMu.Lock()
		oooChunks += len(s.outOfOrder)
		s.rxMu.Unlock()
	}
	return activeStreams, winZeroStreams, oooChunks
}

// DialStream opens a new multiplexed L4 TCP stream to targetHostPort (client side).
func (e *Engine) DialStream(ctx context.Context, targetHostPort string) (*Stream, error) {
	addrBytes, err := proto.EncodeTargetAddr(targetHostPort)
	if err != nil {
		return nil, err
	}
	pairID, maxPay, err := e.cfg.Carrier.SelectPair()
	if err != nil {
		return nil, err
	}
	if maxPay <= 0 {
		maxPay = e.cfg.MaxDataPayload
	}

	sid := e.nextID.Add(2)
	st := newStream(e, sid, pairID, targetHostPort, maxPay, false)

	e.streamsMu.Lock()
	e.streams[sid] = st
	e.streamsMu.Unlock()
	e.ActiveStreams.Add(1)
	e.TotalStreams.Add(1)

	actualPair, err := e.cfg.Carrier.SendFrame(pairID, proto.Frame{
		Type:     proto.FrameOpen,
		StreamID: sid,
		Payload:  addrBytes,
	})
	if err != nil {
		e.removeStream(sid)
		return nil, err
	}
	if actualPair != "" && actualPair != pairID {
		st.setStickyPair(actualPair)
	}

	// Wait for FrameOpenAck from server
	select {
	case <-ctx.Done():
		_ = st.Close()
		return nil, ctx.Err()
	case <-e.ctx.Done():
		_ = st.Close()
		return nil, e.ctx.Err()
	case openErr := <-st.openAckCh:
		if openErr != nil {
			e.removeStream(sid)
			return nil, openErr
		}
		return st, nil
	}
}

// Ping sends an encrypted FramePing over pairID to measure RTT and keep the call signaling path warm.
func (e *Engine) Ping(pairID string) error {
	var p [8]byte
	binary.BigEndian.PutUint64(p[:], uint64(time.Now().UnixNano()))
	_, err := e.cfg.Carrier.SendFrame(pairID, proto.Frame{
		Type:     proto.FramePing,
		StreamID: 0,
		Payload:  p[:],
	})
	return err
}

// SetUDPHandler registers an asynchronous callback for incoming FrameUDPDgram replies on the client.
func (e *Engine) SetUDPHandler(fn func(flowID uint32, srcAddr string, data []byte)) {
	e.udpHandlerMu.Lock()
	e.udpHandler = fn
	e.udpHandlerMu.Unlock()
}

// SendUDP sends a UDP datagram (such as a DNS query) over the tunnel.
func (e *Engine) SendUDP(flowID uint32, targetHostPort string, payload []byte) error {
	addrBytes, err := proto.EncodeTargetAddr(targetHostPort)
	if err != nil {
		return err
	}
	pairID, _, err := e.cfg.Carrier.SelectPair()
	if err != nil {
		return err
	}
	buf := make([]byte, len(addrBytes)+len(payload))
	copy(buf, addrBytes)
	copy(buf[len(addrBytes):], payload)

	_, err = e.cfg.Carrier.SendFrame(pairID, proto.Frame{
		Type:     proto.FrameUDPDgram,
		StreamID: flowID,
		Payload:  buf,
	})
	if err == nil {
		e.BytesTx.Add(int64(len(payload)))
	}
	return err
}

// ExchangeUDP performs a single request/response UDP round-trip (ideal for DNS queries).
func (e *Engine) ExchangeUDP(ctx context.Context, targetHostPort string, query []byte) ([]byte, error) {
	flowID := e.nextID.Add(2) | 0x80000000
	ch := make(chan []byte, 1)
	e.udpWaitersMu.Lock()
	e.udpWaiters[flowID] = ch
	e.udpWaitersMu.Unlock()
	defer func() {
		e.udpWaitersMu.Lock()
		delete(e.udpWaiters, flowID)
		e.udpWaitersMu.Unlock()
	}()

	if err := e.SendUDP(flowID, targetHostPort, query); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-e.ctx.Done():
		return nil, e.ctx.Err()
	case resp := <-ch:
		return resp, nil
	}
}

// HandleBatch decodes a decrypted batch buffer arriving from pairID and dispatches all contained frames.
func (e *Engine) HandleBatch(pairID string, plainBatch []byte) error {
	frames, err := proto.DecodeBatch(plainBatch)
	if err != nil {
		return err
	}
	e.HandleFrames(pairID, frames)
	return nil
}

// HandlePacket decodes either an ARQ v2 ReliablePacket (handling SACK/dedup via rel) or a legacy v1 batch.
func (e *Engine) HandlePacket(pairID string, plain []byte, rel *ReliableLink) error {
	pkt, isV2, err := proto.DecodeReliablePacket(plain)
	if err != nil {
		return err
	}
	if !isV2 {
		return e.HandleBatch(pairID, plain)
	}
	if rel != nil {
		if !rel.AcceptIncoming(pkt) {
			return nil // pure ACK or already-processed duplicate packet
		}
	} else if (pkt.Flags & proto.ReliableFlagAckOnly) != 0 {
		return nil
	}
	if len(pkt.Body) == 0 {
		return nil
	}
	return e.HandleBatch(pairID, pkt.Body)
}

// HandleFrames dispatches decoded mux frames arriving from pairID.
func (e *Engine) HandleFrames(pairID string, frames []proto.Frame) {
	for _, f := range frames {
		switch f.Type {
		case proto.FramePing:
			if len(f.Payload) >= 8 {
				_, _ = e.cfg.Carrier.SendFrame(pairID, proto.Frame{
					Type:     proto.FramePong,
					StreamID: 0,
					Payload:  f.Payload[:8],
				})
			}

		case proto.FramePong:
			if len(f.Payload) >= 8 {
				sentNs := int64(binary.BigEndian.Uint64(f.Payload[:8]))
				rtt := time.Duration(time.Now().UnixNano() - sentNs)
				if rtt > 0 && rtt < 2*time.Minute {
					ms := rtt.Milliseconds()
					if ms == 0 {
						ms = 1
					}
					e.LastRTTMillis.Store(ms)
				}
			}

		case proto.FrameFileRef:
			if e.cfg.OnFileRef != nil {
				ref, err := proto.DecodeFileRefPayload(f.Payload)
				if err == nil {
					go e.cfg.OnFileRef(pairID, ref)
				}
			}

		case proto.FrameOpen:
			if e.cfg.IsServer {
				e.handleServerOpen(pairID, f)
			}

		case proto.FrameOpenAck:
			st := e.getStream(f.StreamID)
			if st != nil {
				st.handleOpenAck(f.Payload)
			}

		case proto.FrameData:
			st := e.getStream(f.StreamID)
			if st != nil {
				if pairID != "" && st.StickyPair() != pairID {
					st.setStickyPair(pairID)
				}
				seq, data, err := proto.ParseDataFrame(f.Payload)
				if err == nil {
					e.BytesRx.Add(int64(len(data)))
					st.handleIncomingData(seq, data)
				}
			} else if e.cfg.IsServer {
				// Inform peer stream does not exist
				_, _ = e.cfg.Carrier.SendFrame(pairID, proto.Frame{Type: proto.FrameRst, StreamID: f.StreamID})
			}

		case proto.FrameFin:
			st := e.getStream(f.StreamID)
			if st != nil {
				if pairID != "" && st.StickyPair() != pairID {
					st.setStickyPair(pairID)
				}
				finalSeq, hasSeq := proto.ParseFinFrame(f.Payload)
				st.handleIncomingFin(finalSeq, hasSeq)
			}

		case proto.FrameRst:
			st := e.getStream(f.StreamID)
			if st != nil {
				e.removeStream(f.StreamID)
				st.abortLocal(errors.New("mux: peer reset stream"))
			}

		case proto.FrameWinAck:
			st := e.getStream(f.StreamID)
			if st != nil {
				if pairID != "" && st.StickyPair() != pairID {
					st.setStickyPair(pairID)
				}
				if credit, err := proto.ParseWinAckFrame(f.Payload); err == nil && credit > 0 {
					st.addSendWindow(int(credit))
				}
			}

		case proto.FrameUDPDgram:
			if e.cfg.IsServer {
				e.handleServerUDP(pairID, f)
			} else {
				e.handleClientUDP(f)
			}
		}
	}
}

func (e *Engine) handleServerOpen(pairID string, f proto.Frame) {
	target, _, err := proto.DecodeTargetAddr(f.Payload)
	if err != nil {
		_, _ = e.cfg.Carrier.SendFrame(pairID, proto.Frame{
			Type:     proto.FrameOpenAck,
			StreamID: f.StreamID,
			Payload:  append([]byte{0x01}, []byte(err.Error())...),
		})
		return
	}

	e.streamsMu.Lock()
	if _, exists := e.streams[f.StreamID]; exists {
		e.streamsMu.Unlock()
		return
	}
	st := newStream(e, f.StreamID, pairID, target, e.cfg.MaxDataPayload, true)
	e.streams[f.StreamID] = st
	e.streamsMu.Unlock()
	e.ActiveStreams.Add(1)
	e.TotalStreams.Add(1)

	go func() {
		dctx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
		conn, err := e.cfg.DialTCP(dctx, target)
		cancel()
		if err != nil {
			e.removeStream(f.StreamID)
			st.abortLocal(err)
			msg := err.Error()
			if len(msg) > 120 {
				msg = msg[:120]
			}
			_, _ = e.cfg.Carrier.SendFrame(pairID, proto.Frame{
				Type:     proto.FrameOpenAck,
				StreamID: f.StreamID,
				Payload:  append([]byte{0x01}, []byte(msg)...),
			})
			return
		}

		_, err = e.cfg.Carrier.SendFrame(pairID, proto.Frame{
			Type:     proto.FrameOpenAck,
			StreamID: f.StreamID,
			Payload:  []byte{0x00},
		})
		if err != nil {
			_ = conn.Close()
			e.removeStream(f.StreamID)
			st.abortLocal(err)
			return
		}

		bridgeConnAndStream(conn, st)
	}()
}

func bridgeConnAndStream(conn net.Conn, st *Stream) {
	var wg sync.WaitGroup
	wg.Add(2)

	// Remote TCP -> Mux Stream
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(st, conn, buf)
		_ = st.CloseWrite()
	}()

	// Mux Stream -> Remote TCP
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		_, _ = io.CopyBuffer(conn, st, buf)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	wg.Wait()
	_ = conn.Close()
	_ = st.Close()
}

func (e *Engine) handleServerUDP(pairID string, f proto.Frame) {
	target, n, err := proto.DecodeTargetAddr(f.Payload)
	if err != nil || n >= len(f.Payload) {
		return
	}
	dgram := f.Payload[n:]
	e.BytesRx.Add(int64(len(dgram)))

	key := fmt.Sprintf("%d|%s", f.StreamID, target)
	e.udpNatMu.Lock()
	ent, ok := e.udpNat[key]
	if !ok {
		dctx, cancel := context.WithTimeout(e.ctx, 6*time.Second)
		uconn, err := e.cfg.DialUDP(dctx, target)
		cancel()
		if err != nil {
			e.udpNatMu.Unlock()
			return
		}
		ent = &udpNatEntry{
			conn:       uconn,
			flowID:     f.StreamID,
			targetAddr: target,
		}
		ent.pairID.Store(pairID)
		ent.lastUsedNs.Store(time.Now().UnixNano())
		e.udpNat[key] = ent
		go e.readServerUDPLoop(key, ent)
	} else {
		ent.pairID.Store(pairID)
		ent.lastUsedNs.Store(time.Now().UnixNano())
	}
	e.udpNatMu.Unlock()

	_ = ent.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = ent.conn.Write(dgram)
}

func (e *Engine) readServerUDPLoop(key string, ent *udpNatEntry) {
	defer func() {
		e.udpNatMu.Lock()
		delete(e.udpNat, key)
		e.udpNatMu.Unlock()
		_ = ent.conn.Close()
	}()

	addrBytes, err := proto.EncodeTargetAddr(ent.targetAddr)
	if err != nil {
		return
	}
	buf := make([]byte, 65535)
	for {
		_ = ent.conn.SetReadDeadline(time.Now().Add(35 * time.Second))
		n, err := ent.conn.Read(buf)
		if err != nil {
			return
		}
		ent.lastUsedNs.Store(time.Now().UnixNano())
		e.BytesTx.Add(int64(n))

		out := make([]byte, len(addrBytes)+n)
		copy(out, addrBytes)
		copy(out[len(addrBytes):], buf[:n])
		pid, _ := ent.pairID.Load().(string)
		actual, sendErr := e.cfg.Carrier.SendFrame(pid, proto.Frame{
			Type:     proto.FrameUDPDgram,
			StreamID: ent.flowID,
			Payload:  out,
		})
		if sendErr == nil && actual != "" && actual != pid {
			ent.pairID.Store(actual)
		}
	}
}

func (e *Engine) gcUDPNatLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-35 * time.Second).UnixNano()
			e.udpNatMu.Lock()
			for k, ent := range e.udpNat {
				if ent.lastUsedNs.Load() < cutoff {
					_ = ent.conn.Close()
					delete(e.udpNat, k)
				}
			}
			e.udpNatMu.Unlock()
		}
	}
}

func (e *Engine) handleClientUDP(f proto.Frame) {
	srcAddr, n, err := proto.DecodeTargetAddr(f.Payload)
	if err != nil || n > len(f.Payload) {
		return
	}
	dgram := make([]byte, len(f.Payload)-n)
	copy(dgram, f.Payload[n:])
	e.BytesRx.Add(int64(len(dgram)))

	e.udpWaitersMu.Lock()
	waitCh, waiting := e.udpWaiters[f.StreamID]
	e.udpWaitersMu.Unlock()
	if waiting {
		select {
		case waitCh <- dgram:
		default:
		}
		return
	}

	e.udpHandlerMu.RLock()
	cb := e.udpHandler
	e.udpHandlerMu.RUnlock()
	if cb != nil {
		cb(f.StreamID, srcAddr, dgram)
	}
}

func (e *Engine) getStream(id uint32) *Stream {
	e.streamsMu.RLock()
	st := e.streams[id]
	e.streamsMu.RUnlock()
	return st
}

func (e *Engine) removeStream(id uint32) {
	e.streamsMu.Lock()
	_, existed := e.streams[id]
	delete(e.streams, id)
	e.streamsMu.Unlock()
	if existed {
		e.ActiveStreams.Add(-1)
	}
}

// ─── Multiplexed L4 TCP Stream (implements net.Conn) ───

type muxAddr string

func (a muxAddr) Network() string { return "tcp" }
func (a muxAddr) String() string  { return string(a) }

// Stream represents a single flow-controlled, in-order reassembled L4 TCP stream.
type Stream struct {
	engine     *Engine
	id         uint32
	target     string
	maxPayload int

	pairMu sync.RWMutex
	pairID string

	openOnce  sync.Once
	openAckCh chan error

	// Receive reassembly & read buffer
	rxMu        sync.Mutex
	rxCond      *sync.Cond
	rxBuf       bytes.Buffer
	nextRxSeq   uint32
	outOfOrder  map[uint32][]byte
	finReceived bool
	finSeq      uint32
	rxEOF       bool
	unackedRead int
	readDead    time.Time

	// Transmit window & ChunkSeq
	txMu      sync.Mutex
	txCond    *sync.Cond
	sendWin   int
	nextTxSeq uint32
	txFinSent bool
	writeDead time.Time

	closeOnce sync.Once
	closedErr error
	closed    atomic.Bool
}

func newStream(e *Engine, id uint32, pairID string, target string, maxPayload int, alreadyOpen bool) *Stream {
	if maxPayload <= 0 || maxPayload > 3072 {
		maxPayload = 3072
	}
	s := &Stream{
		engine:     e,
		id:         id,
		target:     target,
		maxPayload: maxPayload,
		pairID:     pairID,
		openAckCh:  make(chan error, 1),
		outOfOrder: make(map[uint32][]byte),
		sendWin:    e.currentStreamWindow(),
	}
	s.rxCond = sync.NewCond(&s.rxMu)
	s.txCond = sync.NewCond(&s.txMu)
	if alreadyOpen {
		s.openOnce.Do(func() {
			close(s.openAckCh)
		})
	}
	return s
}

// StickyPair returns the call pair ID currently pinned to this stream.
func (s *Stream) StickyPair() string {
	s.pairMu.RLock()
	defer s.pairMu.RUnlock()
	return s.pairID
}

func (s *Stream) setStickyPair(pairID string) {
	s.pairMu.Lock()
	s.pairID = pairID
	s.pairMu.Unlock()
}

func (s *Stream) sendOnStickyPair(f proto.Frame) error {
	pid := s.StickyPair()
	actual, err := s.engine.cfg.Carrier.SendFrame(pid, f)
	if err != nil {
		return err
	}
	if actual != "" && actual != pid {
		s.setStickyPair(actual)
	}
	return nil
}

func (s *Stream) handleOpenAck(payload []byte) {
	s.openOnce.Do(func() {
		if len(payload) > 0 && payload[0] == 0x00 {
			s.openAckCh <- nil
		} else {
			msg := "remote dial failed"
			if len(payload) > 1 {
				msg = string(payload[1:])
			}
			s.openAckCh <- fmt.Errorf("mux: remote dial %s: %s", s.target, msg)
		}
	})
}

func (s *Stream) handleIncomingData(seq uint32, data []byte) {
	s.rxMu.Lock()
	if s.rxEOF || s.closed.Load() {
		s.rxMu.Unlock()
		return
	}

	if seq == s.nextRxSeq {
		s.rxBuf.Write(data)
		s.nextRxSeq++
		for {
			queued, ok := s.outOfOrder[s.nextRxSeq]
			if !ok {
				break
			}
			delete(s.outOfOrder, s.nextRxSeq)
			s.rxBuf.Write(queued)
			s.nextRxSeq++
		}
		if s.finReceived && s.nextRxSeq >= s.finSeq {
			s.rxEOF = true
		}
		s.rxCond.Broadcast()
	} else if seq > s.nextRxSeq {
		// Cap out-of-order queue to prevent unbounded memory while supporting fast pipelined bursts
		if len(s.outOfOrder) < 2048 {
			if _, dup := s.outOfOrder[seq]; !dup {
				cp := make([]byte, len(data))
				copy(cp, data)
				s.outOfOrder[seq] = cp
			}
		}
	}
	s.rxMu.Unlock()
}

func (s *Stream) handleIncomingFin(finalSeq uint32, hasSeq bool) {
	s.rxMu.Lock()
	s.finReceived = true
	if !hasSeq || s.nextRxSeq >= finalSeq {
		s.finSeq = s.nextRxSeq
		s.rxEOF = true
	} else {
		s.finSeq = finalSeq
	}
	s.rxCond.Broadcast()
	s.rxMu.Unlock()
}

func (s *Stream) addSendWindow(credit int) {
	s.txMu.Lock()
	s.sendWin += credit
	s.txCond.Broadcast()
	s.txMu.Unlock()
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var ackToSend uint32

	s.rxMu.Lock()
	for s.rxBuf.Len() == 0 && !s.rxEOF && !s.closed.Load() {
		if !s.readDead.IsZero() {
			rem := time.Until(s.readDead)
			if rem <= 0 {
				s.rxMu.Unlock()
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.AfterFunc(rem, func() { s.rxCond.Broadcast() })
			s.rxCond.Wait()
			timer.Stop()
			continue
		}
		s.rxCond.Wait()
	}

	if s.rxBuf.Len() > 0 {
		n, _ := s.rxBuf.Read(p)
		s.unackedRead += n
		threshold := s.engine.currentStreamWindow() / 6
		if threshold < 16384 {
			threshold = 16384
		}
		if threshold > 65536 {
			threshold = 65536
		}
		if s.unackedRead >= threshold && !s.rxEOF && !s.closed.Load() {
			ackToSend = uint32(s.unackedRead)
			s.unackedRead = 0
		}
		s.rxMu.Unlock()

		if ackToSend > 0 {
			_ = s.sendOnStickyPair(proto.NewWinAckFrame(s.id, ackToSend))
		}
		return n, nil
	}

	closedErr := s.closedErr
	rxEOF := s.rxEOF
	s.rxMu.Unlock()

	if rxEOF {
		return 0, io.EOF
	}
	if closedErr != nil {
		return 0, closedErr
	}
	return 0, io.EOF
}

func (s *Stream) Write(p []byte) (int, error) {
	totalWritten := 0
	for len(p) > 0 {
		s.txMu.Lock()
		for s.sendWin <= 0 && !s.txFinSent && !s.closed.Load() {
			if !s.writeDead.IsZero() {
				rem := time.Until(s.writeDead)
				if rem <= 0 {
					s.txMu.Unlock()
					return totalWritten, os.ErrDeadlineExceeded
				}
				timer := time.AfterFunc(rem, func() { s.txCond.Broadcast() })
				s.txCond.Wait()
				timer.Stop()
				continue
			}
			s.txCond.Wait()
		}
		if s.closed.Load() || s.txFinSent {
			err := s.closedErr
			if err == nil {
				err = io.ErrClosedPipe
			}
			s.txMu.Unlock()
			return totalWritten, err
		}

		chunkLen := len(p)
		if chunkLen > s.maxPayload {
			chunkLen = s.maxPayload
		}
		if chunkLen > s.sendWin {
			chunkLen = s.sendWin
		}
		seq := s.nextTxSeq
		s.nextTxSeq++
		s.sendWin -= chunkLen
		chunk := make([]byte, chunkLen)
		copy(chunk, p[:chunkLen])
		s.txMu.Unlock()

		if err := s.sendOnStickyPair(proto.NewDataFrame(s.id, seq, chunk)); err != nil {
			return totalWritten, err
		}
		s.engine.BytesTx.Add(int64(chunkLen))
		totalWritten += chunkLen
		p = p[chunkLen:]
	}
	return totalWritten, nil
}

// CloseWrite sends a half-close FrameFin while still allowing incoming reads.
func (s *Stream) CloseWrite() error {
	s.txMu.Lock()
	if s.txFinSent || s.closed.Load() {
		s.txMu.Unlock()
		return nil
	}
	s.txFinSent = true
	finalSeq := s.nextTxSeq
	s.txCond.Broadcast()
	s.txMu.Unlock()

	return s.sendOnStickyPair(proto.NewFinFrame(s.id, finalSeq))
}

func (s *Stream) Close() error {
	var sendFin bool
	var finalSeq uint32
	var sendRst bool

	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.engine.removeStream(s.id)

		s.txMu.Lock()
		if !s.txFinSent {
			s.txFinSent = true
			finalSeq = s.nextTxSeq
			sendFin = true
		}
		s.txCond.Broadcast()
		s.txMu.Unlock()

		s.rxMu.Lock()
		if !s.rxEOF {
			sendRst = true
		}
		if s.closedErr == nil {
			s.closedErr = net.ErrClosed
		}
		s.rxCond.Broadcast()
		s.rxMu.Unlock()
	})

	if sendFin && !sendRst {
		_ = s.sendOnStickyPair(proto.NewFinFrame(s.id, finalSeq))
	} else if sendRst {
		_ = s.sendOnStickyPair(proto.Frame{Type: proto.FrameRst, StreamID: s.id})
	}
	s.openOnce.Do(func() {
		s.openAckCh <- net.ErrClosed
	})
	return nil
}

func (s *Stream) abortLocal(err error) {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.rxMu.Lock()
		s.closedErr = err
		s.rxCond.Broadcast()
		s.rxMu.Unlock()

		s.txMu.Lock()
		s.txFinSent = true
		s.txCond.Broadcast()
		s.txMu.Unlock()
	})
	s.openOnce.Do(func() {
		s.openAckCh <- err
	})
}

func (s *Stream) LocalAddr() net.Addr  { return muxAddr("mux-local") }
func (s *Stream) RemoteAddr() net.Addr { return muxAddr(s.target) }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.rxMu.Lock()
	s.readDead = t
	s.rxCond.Broadcast()
	s.rxMu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.txMu.Lock()
	s.writeDead = t
	s.txCond.Broadcast()
	s.txMu.Unlock()
	return nil
}
