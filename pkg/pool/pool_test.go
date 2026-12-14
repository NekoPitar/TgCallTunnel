package pool

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gotd/td/telegram"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"

	"tgcalltunnel/pkg/proto"
	"tgcalltunnel/pkg/tgsession"
)

type mockCall struct {
	doneCh  chan struct{}
	once    sync.Once
	sendErr error
	mu      sync.Mutex
}

func newMockCall() *mockCall {
	return &mockCall{doneCh: make(chan struct{})}
}

func (m *mockCall) SendSignaling(_ context.Context, _ []byte) error {
	m.mu.Lock()
	err := m.sendErr
	m.mu.Unlock()
	return err
}

func (m *mockCall) Discard(_ context.Context) error {
	m.once.Do(func() { close(m.doneCh) })
	return nil
}

func (m *mockCall) Done() <-chan struct{}        { return m.doneCh }
func (m *mockCall) API() *tg.Client              { return nil }
func (m *mockCall) Client() *telegram.Client     { return nil }
func (m *mockCall) LookupFileRef(_ int64) []byte { return nil }
func (m *mockCall) UploadHybridBlock(_ context.Context, _ []byte, _ [12]byte) (proto.FileRefPayload, error) {
	return proto.FileRefPayload{}, errors.New("not used")
}

type scriptedDialer struct {
	mu    sync.Mutex
	calls map[string]*mockCall
	errs  map[string]error
}

func (d *scriptedDialer) DialPair(_ context.Context, pair *AccountPair, _ func(data []byte)) (CallHandle, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err, ok := d.errs[pair.ID]; ok && err != nil {
		return nil, err
	}
	mc := newMockCall()
	d.calls[pair.ID] = mc
	return mc, nil
}

func TestMatchPairsByDCAndFloodWaitReserveFailover(t *testing.T) {
	clients := []tgsession.AccountSession{
		{Name: "c1", UserID: 101, DCID: 2},
		{Name: "c2", UserID: 102, DCID: 4},
		{Name: "c3", UserID: 103, DCID: 2},
	}
	servers := []tgsession.ServerPeer{
		{Name: "s1", UserID: 201, DCID: 4},
		{Name: "s2", UserID: 202, DCID: 2},
		{Name: "s3", UserID: 203, DCID: 5},
	}

	matched := MatchPairsByDC(clients, servers)
	if len(matched) != 3 {
		t.Fatalf("expected 3 pairs, got %d", len(matched))
	}
	// First two pairs must be same-DC (DC2<->DC2 and DC4<->DC4)!
	if !matched[0].SameDC || !matched[1].SameDC {
		t.Fatalf("expected first 2 pairs to be SameDC, got %+v %+v", matched[0], matched[1])
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dialer := &scriptedDialer{
		calls: make(map[string]*mockCall),
		errs:  make(map[string]error),
	}

	tuning := tgsession.DefaultTuning()
	tuning.ActivePairs = 1 // 1 active + 2 reserve pairs
	tuning.BatchIntervalMs = 10

	pm, err := NewPoolManager(ctx, ClientPoolOptions{
		PSK:          "test-pool-psk-123",
		Clients:      clients,
		Servers:      servers,
		Tuning:       tuning,
		CustomDialer: dialer,
	})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	defer pm.Close()

	pm.Start()
	if err := pm.WaitFirstActive(ctx); err != nil {
		t.Fatalf("WaitFirstActive: %v", err)
	}

	firstPair, _, err := pm.SelectPair()
	if err != nil || firstPair != "pair-1" {
		t.Fatalf("expected pair-1 active first, got %q (err=%v)", firstPair, err)
	}

	// Simulate FLOOD_WAIT_2 on pair-1 and USER_DEACTIVATED_BAN on pair-2 -> pair-3 must promote automatically!
	dialer.mu.Lock()
	c1 := dialer.calls["pair-1"]
	dialer.errs["pair-2"] = tgerr.New(401, "USER_DEACTIVATED_BAN")
	dialer.mu.Unlock()

	c1.mu.Lock()
	c1.sendErr = tgerr.New(420, "FLOOD_WAIT_2")
	c1.mu.Unlock()

	// Trigger send on pair-1 so batcher hits FLOOD_WAIT_2
	_, _ = pm.SendFrame("pair-1", proto.Frame{Type: proto.FramePing, StreamID: 0, Payload: make([]byte, 8)})

	// Wait for supervisor to put pair-1 in COOLDOWN, mark pair-2 DEAD, and promote pair-3 to ACTIVE!
	deadline := time.Now().Add(5 * time.Second)
	promoted := false
	for time.Now().Before(deadline) {
		snap := pm.Snapshot()
		if snap.Active == 1 && snap.Cooldown == 1 && snap.Dead == 1 {
			pid, _, serr := pm.SelectPair()
			if serr == nil && pid == "pair-3" {
				promoted = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !promoted {
		t.Fatalf("expected reserve promotion to pair-3 with 1 cooldown & 1 dead, got snapshot: %+v", pm.Snapshot())
	}
}
