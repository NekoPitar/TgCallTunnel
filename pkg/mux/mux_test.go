package mux

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"tgcalltunnel/pkg/crypto"
	"tgcalltunnel/pkg/proto"
)

type pipeCarrier struct {
	mu          sync.Mutex
	activePair  string
	maxPayload  int
	batchers    map[string]*Batcher
	dropPairSet map[string]bool
}

func (p *pipeCarrier) SelectPair() (string, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.activePair, p.maxPayload, nil
}

func (p *pipeCarrier) SendFrame(pairID string, f proto.Frame) (string, error) {
	p.mu.Lock()
	if p.dropPairSet[pairID] || p.batchers[pairID] == nil {
		pairID = p.activePair
	}
	b := p.batchers[pairID]
	p.mu.Unlock()
	b.Enqueue(f)
	return pairID, nil
}

func TestMuxEndToEndWithBatchingEncryptionHybridAndFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Start a local echo TCP server simulating internet destination reached from VPS
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	psk := "super-secret-test-psk-2026"
	cBox, _ := crypto.NewBox(psk, 12)
	sBox, _ := crypto.NewBox(psk, 12)

	var clientEngine, serverEngine *Engine

	// Simulated Telegram File storage for hybrid_file_downlink
	var fileStoreMu sync.Mutex
	fileStore := make(map[int64][]byte)
	var nextDocID int64 = 100

	clientCarrier := &pipeCarrier{
		activePair:  "pair-1",
		maxPayload:  4096,
		batchers:    make(map[string]*Batcher),
		dropPairSet: make(map[string]bool),
	}
	serverCarrier := &pipeCarrier{
		activePair:  "pair-1",
		maxPayload:  4096,
		batchers:    make(map[string]*Batcher),
		dropPairSet: make(map[string]bool),
	}

	setupPair := func(pairID string) {
		cb := NewBatcher(BatcherConfig{
			BatchInterval: 15 * time.Millisecond,
			MaxChunkBytes: 8192,
			MaxPPS:        80,
			Box:           cBox,
			SendSignaling: func(ctx context.Context, pkt []byte) error {
				plain, err := sBox.OpenPacket(pkt)
				if err != nil {
					return err
				}
				return serverEngine.HandleBatch(pairID, plain)
			},
		})
		sb := NewBatcher(BatcherConfig{
			BatchInterval:        15 * time.Millisecond,
			MaxChunkBytes:        8192,
			MaxPPS:               80,
			Box:                  sBox,
			HybridEnabled:        true,
			HybridThresholdBytes: 32 * 1024,
			HybridUpload: func(ctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error) {
				fileStoreMu.Lock()
				nextDocID++
				id := nextDocID
				cp := make([]byte, len(cipherBlob))
				copy(cp, cipherBlob)
				fileStore[id] = cp
				fileStoreMu.Unlock()
				return proto.FileRefPayload{
					DocID: id,
					Size:  int32(len(cp)),
					Nonce: nonce,
				}, nil
			},
			SendSignaling: func(ctx context.Context, pkt []byte) error {
				plain, err := cBox.OpenPacket(pkt)
				if err != nil {
					return err
				}
				return clientEngine.HandleBatch(pairID, plain)
			},
		})
		clientCarrier.batchers[pairID] = cb
		serverCarrier.batchers[pairID] = sb
		go func() { _ = cb.Run(ctx) }()
		go func() { _ = sb.Run(ctx) }()
	}

	setupPair("pair-1")
	setupPair("pair-2")

	clientEngine = NewEngine(ctx, Config{
		IsServer:          false,
		Carrier:           clientCarrier,
		StreamWindowBytes: 256 * 1024,
		MaxDataPayload:    4096,
		OnFileRef: func(pairID string, ref proto.FileRefPayload) {
			fileStoreMu.Lock()
			blob := fileStore[ref.DocID]
			fileStoreMu.Unlock()
			plain, err := cBox.OpenFileBlock(blob, ref.Nonce)
			if err != nil {
				t.Errorf("OpenFileBlock failed: %v", err)
				return
			}
			_ = clientEngine.HandleBatch(pairID, plain)
		},
	})
	defer clientEngine.Close()

	serverEngine = NewEngine(ctx, Config{
		IsServer:          true,
		Carrier:           serverCarrier,
		StreamWindowBytes: 256 * 1024,
		MaxDataPayload:    4096,
	})
	defer serverEngine.Close()

	// Dial stream pinned to pair-1
	st, err := clientEngine.DialStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}

	// Send 150 KB (triggers hybrid_file_downlink + mid-stream failover from pair-1 to pair-2!)
	payload := make([]byte, 150*1024)
	_, _ = rand.Read(payload)

	errCh := make(chan error, 1)
	go func() {
		_, err := st.Write(payload[:75*1024])
		if err != nil {
			errCh <- err
			return
		}
		// Simulate pair-1 entering FLOOD_WAIT cooldown mid-stream -> failover to pair-2!
		clientCarrier.mu.Lock()
		clientCarrier.dropPairSet["pair-1"] = true
		clientCarrier.activePair = "pair-2"
		clientCarrier.mu.Unlock()
		serverCarrier.mu.Lock()
		serverCarrier.dropPairSet["pair-1"] = true
		serverCarrier.activePair = "pair-2"
		serverCarrier.mu.Unlock()

		_, err = st.Write(payload[75*1024:])
		if err != nil {
			errCh <- err
			return
		}
		errCh <- st.CloseWrite()
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll from stream: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write error: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed 150KB mismatch after hybrid downlink + mid-stream pair failover (got %d bytes, want %d)", len(got), len(payload))
	}

	fileStoreMu.Lock()
	hybridUsed := len(fileStore)
	fileStoreMu.Unlock()
	if hybridUsed == 0 {
		t.Fatalf("expected hybrid_file_downlink to be triggered for 150KB burst")
	}
}

func TestMuxReliableARQPacketLossAndOutOfOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Start local echo TCP server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	psk := "arq-lossy-test-psk-2026"
	cBox, _ := crypto.NewBox(psk, 12)
	sBox, _ := crypto.NewBox(psk, 12)

	var clientEngine, serverEngine *Engine
	var clientRel, serverRel *ReliableLink

	clientCarrier := &pipeCarrier{activePair: "p1", maxPayload: 4096, batchers: make(map[string]*Batcher), dropPairSet: make(map[string]bool)}
	serverCarrier := &pipeCarrier{activePair: "p1", maxPayload: 4096, batchers: make(map[string]*Batcher), dropPairSet: make(map[string]bool)}

	var dropCounterMu sync.Mutex
	dropCounter := 0
	nextDropAndJitter := func() (bool, time.Duration) {
		dropCounterMu.Lock()
		dropCounter++
		c := dropCounter
		dropCounterMu.Unlock()
		// Deterministic ~16% packet loss (drop every 6th packet) to simulate Telegram ephemeral update loss!
		return c%6 == 0, time.Duration(c%3) * 3 * time.Millisecond
	}

	var cb, sb *Batcher
	clientRel = NewReliableLink(func(pkt []byte, isRetransmit bool) error {
		if cb != nil {
			cb.EnqueueRawPriority(pkt, isRetransmit)
		}
		return nil
	})
	serverRel = NewReliableLink(func(pkt []byte, isRetransmit bool) error {
		if sb != nil {
			sb.EnqueueRawPriority(pkt, isRetransmit)
		}
		return nil
	})
	go clientRel.Run(ctx)
	go serverRel.Run(ctx)

	cb = NewBatcher(BatcherConfig{
		BatchInterval: 5 * time.Millisecond,
		MaxChunkBytes: 8192,
		MaxPPS:        120,
		MaxInflight:   6,
		Box:           cBox,
		Reliable:      clientRel,
		SendSignaling: func(ctx context.Context, pkt []byte) error {
			drop, jitter := nextDropAndJitter()
			if drop {
				return nil // Silent Telegram ephemeral update drop!
			}
			// Simulate out-of-order network jitter
			time.Sleep(jitter)
			plain, err := sBox.OpenPacket(pkt)
			if err != nil {
				return err
			}
			return serverEngine.HandlePacket("p1", plain, serverRel)
		},
	})
	sb = NewBatcher(BatcherConfig{
		BatchInterval: 5 * time.Millisecond,
		MaxChunkBytes: 8192,
		MaxPPS:        120,
		MaxInflight:   6,
		Box:           sBox,
		Reliable:      serverRel,
		SendSignaling: func(ctx context.Context, pkt []byte) error {
			drop, jitter := nextDropAndJitter()
			if drop {
				return nil // Silent Telegram ephemeral update drop!
			}
			time.Sleep(jitter)
			plain, err := cBox.OpenPacket(pkt)
			if err != nil {
				return err
			}
			return clientEngine.HandlePacket("p1", plain, clientRel)
		},
	})
	clientCarrier.batchers["p1"] = cb
	serverCarrier.batchers["p1"] = sb
	go func() { _ = cb.Run(ctx) }()
	go func() { _ = sb.Run(ctx) }()

	clientEngine = NewEngine(ctx, Config{IsServer: false, Carrier: clientCarrier, StreamWindowBytes: 512 * 1024, MaxDataPayload: 4096})
	defer clientEngine.Close()
	serverEngine = NewEngine(ctx, Config{IsServer: true, Carrier: serverCarrier, StreamWindowBytes: 512 * 1024, MaxDataPayload: 4096})
	defer serverEngine.Close()

	st, err := clientEngine.DialStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialStream under 16%% packet loss: %v", err)
	}

	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)

	wErrCh := make(chan error, 1)
	go func() {
		if _, err := st.Write(payload); err != nil {
			wErrCh <- err
			return
		}
		wErrCh <- st.CloseWrite()
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll under 16%% packet loss: %v", err)
	}
	if werr := <-wErrCh; werr != nil {
		t.Fatalf("Write error: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch under 16%% packet loss (got %d, want %d)", len(got), len(payload))
	}
	if clientRel.Retransmits.Load()+serverRel.Retransmits.Load() == 0 {
		t.Fatalf("expected ARQ retransmissions to have recovered dropped packets")
	}

	// Verify SACK bit-shift collapsed cleanly past >64 packets with zero stuck bits!
	time.Sleep(120 * time.Millisecond)
	sRcv, sSack, _, sFar := serverRel.StateSnapshot()
	cRcv, cSack, _, cFar := clientRel.StateSnapshot()
	if sRcv < 65 || cRcv < 65 {
		t.Fatalf("expected rcvNext to advance well past 64-bit SACK window (server=%d client=%d)", sRcv, cRcv)
	}
	if sSack != 0 || cSack != 0 || sFar != 0 || cFar != 0 {
		t.Fatalf("expected clean SACK collapse after full stream (srv sack=%x far=%d, cli sack=%x far=%d)", sSack, sFar, cSack, cFar)
	}
}

func TestBatcherChunkTooLargeRecoveryWithARQ(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cBox, _ := crypto.NewBox("chunk-shrink-psk", 12)
	sBox, _ := crypto.NewBox("chunk-shrink-psk", 12)
	errTooLong := io.ErrShortBuffer

	var clientEngine, serverEngine *Engine
	var clientRel, serverRel *ReliableLink
	var cb, sb *Batcher

	clientCarrier := &pipeCarrier{activePair: "p1", maxPayload: 4096, batchers: make(map[string]*Batcher), dropPairSet: make(map[string]bool)}
	serverCarrier := &pipeCarrier{activePair: "p1", maxPayload: 4096, batchers: make(map[string]*Batcher), dropPairSet: make(map[string]bool)}

	clientRel = NewReliableLink(func(pkt []byte, isRetransmit bool) error {
		if cb != nil {
			cb.EnqueueRawPriority(pkt, isRetransmit)
		}
		return nil
	})
	serverRel = NewReliableLink(func(pkt []byte, isRetransmit bool) error {
		if sb != nil {
			sb.EnqueueRawPriority(pkt, isRetransmit)
		}
		return nil
	})
	go clientRel.Run(ctx)
	go serverRel.Run(ctx)

	classify := func(e error) (SendErrorAction, time.Duration) {
		if e == errTooLong {
			return SendErrChunkTooLarge, 0
		}
		return SendErrFatal, 0
	}

	// Simulate Telegram enforcing an 8192B signaling cap while client & server start aggressively at 24576B!
	cb = NewBatcher(BatcherConfig{
		BatchInterval:     5 * time.Millisecond,
		MaxChunkBytes:     24576,
		MaxPPS:            120,
		MaxInflight:       6,
		Box:               cBox,
		Reliable:          clientRel,
		ClassifySendError: classify,
		SendSignaling: func(ctx context.Context, pkt []byte) error {
			if len(pkt) > 8192 {
				return errTooLong
			}
			plain, err := sBox.OpenPacket(pkt)
			if err != nil {
				return err
			}
			return serverEngine.HandlePacket("p1", plain, serverRel)
		},
	})
	sb = NewBatcher(BatcherConfig{
		BatchInterval:     5 * time.Millisecond,
		MaxChunkBytes:     24576,
		MaxPPS:            120,
		MaxInflight:       6,
		Box:               sBox,
		Reliable:          serverRel,
		ClassifySendError: classify,
		SendSignaling: func(ctx context.Context, pkt []byte) error {
			if len(pkt) > 8192 {
				return errTooLong
			}
			plain, err := cBox.OpenPacket(pkt)
			if err != nil {
				return err
			}
			return clientEngine.HandlePacket("p1", plain, clientRel)
		},
	})
	clientCarrier.batchers["p1"] = cb
	serverCarrier.batchers["p1"] = sb
	go func() { _ = cb.Run(ctx) }()
	go func() { _ = sb.Run(ctx) }()

	clientEngine = NewEngine(ctx, Config{IsServer: false, Carrier: clientCarrier, StreamWindowBytes: 512 * 1024, MaxDataPayload: 4096})
	defer clientEngine.Close()
	serverEngine = NewEngine(ctx, Config{IsServer: true, Carrier: serverCarrier, StreamWindowBytes: 512 * 1024, MaxDataPayload: 4096})
	defer serverEngine.Close()

	st, err := clientEngine.DialStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}

	payload := make([]byte, 160*1024)
	_, _ = rand.Read(payload)
	wErrCh := make(chan error, 1)
	go func() {
		if _, err := st.Write(payload); err != nil {
			wErrCh <- err
			return
		}
		wErrCh <- st.CloseWrite()
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll after dynamic chunk shrink: %v", err)
	}
	if werr := <-wErrCh; werr != nil {
		t.Fatalf("Write error: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch after chunk shrink (got %d, want %d)", len(got), len(payload))
	}
	if cb.CurrentMaxChunk() > 8192 || sb.CurrentMaxChunk() > 8192 {
		t.Fatalf("expected both batchers to auto-shrink <= 8192B (client=%d server=%d)", cb.CurrentMaxChunk(), sb.CurrentMaxChunk())
	}
}

func TestBatcherInteractivePriorityOverBulk(t *testing.T) {
	b := NewBatcher(BatcherConfig{MaxChunkBytes: 16384, MaxPPS: 20})
	// Flood bulk queue with 80 realistic 1340-byte Android TUN TCP MSS segments from a photo upload on stream #2!
	mssChunk := make([]byte, 1340)
	for i := 0; i < 80; i++ {
		b.Enqueue(proto.NewDataFrame(2, uint32(i), mssChunk))
	}
	// Verify photo-upload 1340B segments were properly classified as BULK (not interactive!) so they coalesce into 16KB batches!
	b.mu.Lock()
	bulkBytes := b.bulkBytes
	sparseLen := len(b.sparseOrder)
	b.mu.Unlock()
	if sparseLen != 0 || bulkBytes < 100*1024 {
		t.Fatalf("expected 1340B photo-upload segments in bulk queue (sparseLen=%d bulkBytes=%d)", sparseLen, bulkBytes)
	}

	// Now enqueue a tiny 64-byte interactive Telegram MTProto ping on stream #1
	b.Enqueue(proto.NewDataFrame(1, 0, make([]byte, 64)))

	// Very first popped batch MUST contain stream #1's interactive ping FIRST ahead of all 80 photo-upload frames,
	// AND pack remaining space up to ~15KB with coalesced bulk frames!
	batch := b.popNextBatch(15500, true)
	if len(batch) < 8 || batch[0].StreamID != 1 {
		t.Fatalf("expected interactive stream #1 first + coalesced bulk chunks, got len=%d first=%+v", len(batch), batch[0])
	}
}

func TestBatcherStrict4096CapAndLearnedChunkPersistence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cBox, _ := crypto.NewBox("strict-4096-cap-psk", 12)
	sBox, _ := crypto.NewBox("strict-4096-cap-psk", 12)
	errTooLong := io.ErrShortBuffer

	var clientEngine, serverEngine *Engine
	var clientRel, serverRel *ReliableLink
	var cb, sb *Batcher

	clientCarrier := &pipeCarrier{activePair: "p1", maxPayload: 3072, batchers: make(map[string]*Batcher), dropPairSet: make(map[string]bool)}
	serverCarrier := &pipeCarrier{activePair: "p1", maxPayload: 3072, batchers: make(map[string]*Batcher), dropPairSet: make(map[string]bool)}

	clientRel = NewReliableLink(func(pkt []byte, isRetransmit bool) error {
		if cb != nil {
			cb.EnqueueRawPriority(pkt, isRetransmit)
		}
		return nil
	})
	serverRel = NewReliableLink(func(pkt []byte, isRetransmit bool) error {
		if sb != nil {
			sb.EnqueueRawPriority(pkt, isRetransmit)
		}
		return nil
	})
	go clientRel.Run(ctx)
	go serverRel.Run(ctx)

	classify := func(e error) (SendErrorAction, time.Duration) {
		if e == errTooLong {
			return SendErrChunkTooLarge, 0
		}
		return SendErrFatal, 0
	}

	// Simulate Telegram strictly rejecting ANY signaling packet > 4096 bytes while starting at 16384B!
	cb = NewBatcher(BatcherConfig{
		BatchInterval:     4 * time.Millisecond,
		MaxChunkBytes:     16384,
		MaxPPS:            120,
		MaxInflight:       4,
		Box:               cBox,
		Reliable:          clientRel,
		ClassifySendError: classify,
		SendSignaling: func(ctx context.Context, pkt []byte) error {
			if len(pkt) > 4096 {
				return errTooLong
			}
			plain, err := sBox.OpenPacket(pkt)
			if err != nil {
				return err
			}
			return serverEngine.HandlePacket("p1", plain, serverRel)
		},
	})
	sb = NewBatcher(BatcherConfig{
		BatchInterval:     4 * time.Millisecond,
		MaxChunkBytes:     16384,
		MaxPPS:            120,
		MaxInflight:       4,
		Box:               sBox,
		Reliable:          serverRel,
		ClassifySendError: classify,
		SendSignaling: func(ctx context.Context, pkt []byte) error {
			if len(pkt) > 4096 {
				return errTooLong
			}
			plain, err := cBox.OpenPacket(pkt)
			if err != nil {
				return err
			}
			return clientEngine.HandlePacket("p1", plain, clientRel)
		},
	})
	clientCarrier.batchers["p1"] = cb
	serverCarrier.batchers["p1"] = sb
	go func() { _ = cb.Run(ctx) }()
	go func() { _ = sb.Run(ctx) }()

	clientEngine = NewEngine(ctx, Config{IsServer: false, Carrier: clientCarrier, StreamWindowBytes: 512 * 1024, MaxDataPayload: 4096})
	defer clientEngine.Close()
	serverEngine = NewEngine(ctx, Config{IsServer: true, Carrier: serverCarrier, StreamWindowBytes: 512 * 1024, MaxDataPayload: 4096})
	defer serverEngine.Close()

	st, err := clientEngine.DialStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatalf("DialStream under 4096B cap: %v", err)
	}

	payload := make([]byte, 96*1024)
	_, _ = rand.Read(payload)
	wErrCh := make(chan error, 1)
	go func() {
		if _, err := st.Write(payload[:48*1024]); err != nil {
			wErrCh <- err
			return
		}
		// Wait until server batcher has hit the 4096B cap and shrunk, then simulate duplicate FrameHello calling ApplyTuning(24576B)!
		deadline := time.Now().Add(4 * time.Second)
		for sb.CurrentMaxChunk() > 4096 && time.Now().Before(deadline) {
			time.Sleep(15 * time.Millisecond)
		}
		sb.ApplyTuning(6*time.Millisecond, 24576, 30, 6, false, 96*1024)
		if sb.CurrentMaxChunk() > 4096 {
			wErrCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := st.Write(payload[48*1024:]); err != nil {
			wErrCh <- err
			return
		}
		wErrCh <- st.CloseWrite()
	}()

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("ReadAll under 4096B cap: %v", err)
	}
	if werr := <-wErrCh; werr != nil {
		t.Fatalf("Write / ApplyTuning guard error: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch under 4096B cap (got %d, want %d)", len(got), len(payload))
	}
	if cb.CurrentMaxChunk() > 4096 || sb.CurrentMaxChunk() > 4096 {
		t.Fatalf("expected both batchers <= 4096B (client=%d server=%d)", cb.CurrentMaxChunk(), sb.CurrentMaxChunk())
	}
}

