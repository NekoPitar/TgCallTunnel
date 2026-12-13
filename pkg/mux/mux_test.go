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
