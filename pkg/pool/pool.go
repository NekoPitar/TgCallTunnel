package pool

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/tg"

	"tgcalltunnel/pkg/crypto"
	"tgcalltunnel/pkg/mtproxy"
	"tgcalltunnel/pkg/mux"
	"tgcalltunnel/pkg/proto"
	"tgcalltunnel/pkg/tgsession"
	"tgcalltunnel/pkg/tgtransport"
)

// PairState represents the lifecycle status of a (client_session <-> server_session) call pair.
type PairState string

const (
	StateInit      PairState = "INIT"
	StateCalling   PairState = "CALLING"
	StateActive    PairState = "ACTIVE"
	StateRedialing PairState = "REDIALING"
	StateCooldown  PairState = "COOLDOWN"
	StateDead      PairState = "DEAD"
)

// ErrNoActivePairs is returned when all pairs are currently dialing, in cooldown, or dead.
var ErrNoActivePairs = errors.New("pool: no ACTIVE call pairs currently available")

// CallHandle abstracts an active 1-on-1 Telegram call (allows deterministic unit testing of PoolManager).
type CallHandle interface {
	SendSignaling(ctx context.Context, data []byte) error
	Discard(ctx context.Context) error
	Done() <-chan struct{}
	API() *tg.Client
	Client() *telegram.Client
	LookupFileRef(docID int64) []byte
	UploadHybridBlock(ctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error)
}

// PairDialer abstracts dialing a 1-on-1 call from a client account to a server peer.
type PairDialer interface {
	DialPair(ctx context.Context, pair *AccountPair, onSignaling func(data []byte)) (CallHandle, error)
}

// AccountPair links one client Telegram session to one server Telegram peer.
type AccountPair struct {
	ID     string
	Client tgsession.AccountSession
	Server tgsession.ServerPeer
	SameDC bool

	mu            sync.RWMutex
	state         PairState
	cooldownUntil time.Time
	lastErr       string
	activeSince     time.Time
	lastRxNs        atomic.Int64
	rxPkts          atomic.Int64
	learnedMaxChunk atomic.Int32
	batcher         *mux.Batcher
	call            CallHandle
	workerRunning   bool
	stopWorker      context.CancelFunc
}

func (p *AccountPair) State() PairState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.state
}

// MatchPairsByDC pairs client sessions and server peers, prioritizing matching DC IDs (1..5).
func MatchPairsByDC(clients []tgsession.AccountSession, servers []tgsession.ServerPeer) []*AccountPair {
	if len(clients) == 0 || len(servers) == 0 {
		return nil
	}
	usedClient := make([]bool, len(clients))
	usedServer := make([]bool, len(servers))
	var pairs []*AccountPair

	// Pass 1: exact non-zero DC match
	for ci, c := range clients {
		if c.DCID <= 0 {
			continue
		}
		for si, s := range servers {
			if usedServer[si] || s.DCID <= 0 {
				continue
			}
			if c.DCID == s.DCID {
				usedClient[ci] = true
				usedServer[si] = true
				pairs = append(pairs, &AccountPair{
					ID:     fmt.Sprintf("pair-%d", len(pairs)+1),
					Client: c,
					Server: s,
					SameDC: true,
					state:  StateInit,
				})
				break
			}
		}
	}

	// Pass 2: pair remaining unmatched clients and servers
	si := 0
	for ci, c := range clients {
		if usedClient[ci] {
			continue
		}
		for si < len(servers) && usedServer[si] {
			si++
		}
		if si >= len(servers) {
			break
		}
		usedClient[ci] = true
		usedServer[si] = true
		pairs = append(pairs, &AccountPair{
			ID:     fmt.Sprintf("pair-%d", len(pairs)+1),
			Client: c,
			Server: servers[si],
			SameDC: c.DCID > 0 && c.DCID == servers[si].DCID,
			state:  StateInit,
		})
	}
	return pairs
}

// PairStatusSnapshot reports per-pair telemetry for logs & UI.
type PairStatusSnapshot struct {
	ID                   string    `json:"id"`
	ClientUserID         int64     `json:"client_user_id"`
	ClientUsername       string    `json:"client_username,omitempty"`
	ServerUserID         int64     `json:"server_user_id"`
	ServerUsername       string    `json:"server_username,omitempty"`
	DCID                 int       `json:"dc_id"`
	SameDC               bool      `json:"same_dc"`
	State                PairState `json:"state"`
	CooldownRemainingSec int       `json:"cooldown_remaining_sec,omitempty"`
	ActiveDurationSec    int       `json:"active_duration_sec,omitempty"`
	ActiveStreams        int       `json:"active_streams"`
	LastError            string    `json:"last_error,omitempty"`
}

// Snapshot summarizes pool health for the Android Main dashboard and CLI status.
type Snapshot struct {
	Active      int                  `json:"active"`
	Standby     int                  `json:"standby"`
	Calling     int                  `json:"calling"`
	Cooldown    int                  `json:"cooldown"`
	Dead        int                  `json:"dead"`
	Total       int                  `json:"total"`
	CallMode    string               `json:"call_mode,omitempty"`
	ActiveProxy string               `json:"active_proxy,omitempty"`
	ProxyRTTMs  int64                `json:"proxy_rtt_ms,omitempty"`
	TunnelRTTMs int64                `json:"tunnel_rtt_ms,omitempty"`
	BytesTx     int64                `json:"bytes_tx"`
	BytesRx     int64                `json:"bytes_rx"`
	Pairs       []PairStatusSnapshot `json:"pairs,omitempty"`
}

// ClientPoolOptions configures the client-side PoolManager.
type ClientPoolOptions struct {
	PSK             string
	APIID           int
	APIHash         string
	Clients         []tgsession.AccountSession
	Servers         []tgsession.ServerPeer
	Tuning          tgsession.PoolTuning
	ProxyMgr        *mtproxy.Manager
	CustomDialer    PairDialer // nil in production (uses live MTProto AccountNodes)
	PersistSessions bool
	Logger          *log.Logger
}

// PoolManager orchestrates a farm of (client <-> server) call pairs, least-loaded sticky routing,
// FLOOD_WAIT cooldowns, automatic reserve promotion, and transparent failover without dropping VPN.
type PoolManager struct {
	opts      ClientPoolOptions
	box       *crypto.Box
	pairs     []*AccountPair
	engine    *mux.Engine
	reliable  *mux.ReliableLink
	clusterID uint64

	rrCounter  atomic.Uint64
	superWake  chan struct{}
	firstReady chan struct{}
	readyOnce  sync.Once

	activeMu sync.Mutex
	activeCh chan struct{}

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewPoolManager initializes a client-side PoolManager and its multiplexed L4 Engine.
func NewPoolManager(parentCtx context.Context, opts ClientPoolOptions) (*PoolManager, error) {
	opts.Tuning.Normalize()
	box, err := crypto.NewBox(opts.PSK, 16)
	if err != nil {
		return nil, err
	}
	pairs := MatchPairsByDC(opts.Clients, opts.Servers)
	if len(pairs) == 0 {
		return nil, errors.New("pool: need at least 1 client session and 1 server peer")
	}

	var cidBuf [8]byte
	_, _ = rand.Read(cidBuf[:])
	clusterID := binary.BigEndian.Uint64(cidBuf[:])
	if clusterID == 0 {
		clusterID = 1
	}

	ctx, cancel := context.WithCancel(parentCtx)
	pm := &PoolManager{
		opts:       opts,
		box:        box,
		pairs:      pairs,
		clusterID:  clusterID,
		superWake:  make(chan struct{}, 1),
		firstReady: make(chan struct{}),
		activeCh:   make(chan struct{}),
		ctx:        ctx,
		cancel:     cancel,
	}

	if pm.opts.CustomDialer == nil {
		pm.opts.CustomDialer = &liveTGNodeDialer{
			pm:    pm,
			nodes: make(map[string]*liveNodeHolder),
		}
	}

	pm.reliable = mux.NewReliableLink(pm.sendRawPacket)
	pm.reliable.SetOnExpire(func(seq uint32, retries int) {
		pm.logf("[ARQ] ⚠️ Клиентский пакет seq=%d потерян после %d попыток!", seq, retries)
	})

	maxPlain := opts.Tuning.MaxChunkBytes - box.Overhead() - proto.ReliableHeaderSize - proto.FrameHeaderSize - 16
	if maxPlain > 3072 {
		maxPlain = 3072
	}
	if maxPlain < 512 {
		maxPlain = 512
	}

	pm.engine = mux.NewEngine(ctx, mux.Config{
		IsServer:          false,
		Carrier:           pm,
		StreamWindowBytes: opts.Tuning.StreamWindowBytes,
		MaxDataPayload:    maxPlain,
		OnFileRef:         pm.handleHybridFileRef,
		Logger:            opts.Logger,
	})
	return pm, nil
}

func (pm *PoolManager) notifyActivePair() {
	pm.activeMu.Lock()
	close(pm.activeCh)
	pm.activeCh = make(chan struct{})
	pm.activeMu.Unlock()
}

func (pm *PoolManager) activeWaitChan() <-chan struct{} {
	pm.activeMu.Lock()
	ch := pm.activeCh
	pm.activeMu.Unlock()
	return ch
}

// Engine returns the L4 stream multiplexer backed by this pool.
func (pm *PoolManager) Engine() *mux.Engine {
	return pm.engine
}

// WaitFirstActive blocks until at least one call pair reaches StateActive or ctx expires.
func (pm *PoolManager) WaitFirstActive(ctx context.Context) error {
	select {
	case <-pm.firstReady:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-pm.ctx.Done():
		return pm.ctx.Err()
	}
}

// Start launches the pool supervisor, keepalive RTT probe, diagnostic logger, and cluster ARQ retransmission loops.
func (pm *PoolManager) Start() {
	pm.wg.Add(4)
	go pm.supervisorLoop()
	go pm.pingKeepaliveLoop()
	go pm.diagLoop()
	go func() {
		defer pm.wg.Done()
		pm.reliable.Run(pm.ctx)
	}()
}

func (pm *PoolManager) sendRawPacket(pkt []byte, isRetransmit bool) error {
	active := pm.activePairs()
	if len(active) == 0 {
		return ErrNoActivePairs
	}
	pick := active[int(pm.rrCounter.Add(1)%uint64(len(active)))]
	pick.mu.RLock()
	b := pick.batcher
	pick.mu.RUnlock()
	if b == nil {
		return ErrNoActivePairs
	}
	b.EnqueueRawPriority(pkt, isRetransmit)
	return nil
}

func (pm *PoolManager) classifyClientSendError(err error) (mux.SendErrorAction, time.Duration) {
	kind, wait := tgtransport.ClassifyError(err)
	switch kind {
	case tgtransport.ErrFloodWait:
		// If a healthy standby pair is ready or wait is long, fail fast so supervisor promotes reserve!
		if pm.hasIdleReserve() || wait > 5*time.Second {
			return mux.SendErrFatal, wait
		}
		return mux.SendErrThrottle, wait
	case tgtransport.ErrChunkTooLarge:
		return mux.SendErrChunkTooLarge, 0
	case tgtransport.ErrAccountDead, tgtransport.ErrCallDropped, tgtransport.ErrPeerFlood:
		return mux.SendErrFatal, wait
	default:
		return mux.SendErrTransient, 0
	}
}

// Close hangs up all active calls cleanly via phone.discardCall and shuts down the pool.
func (pm *PoolManager) Close() error {
	pm.cancel()
	_ = pm.engine.Close()
	for _, p := range pm.pairs {
		p.mu.Lock()
		stop := p.stopWorker
		call := p.call
		p.mu.Unlock()
		if stop != nil {
			stop()
		}
		if call != nil {
			_ = call.Discard(context.Background())
		}
	}
	pm.wg.Wait()
	if ld, ok := pm.opts.CustomDialer.(*liveTGNodeDialer); ok {
		ld.closeAll()
	}
	return nil
}

// SelectPair implements mux.Carrier using least-loaded active stream balancing with round-robin tie-breaking.
func (pm *PoolManager) SelectPair() (string, int, error) {
	active := pm.activePairs()
	if len(active) == 0 {
		// Wait up to 15s with instant wakeup so 1-pair redials or reserve promotions NEVER drop TCP connections!
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		for len(active) == 0 {
			waitCh := pm.activeWaitChan()
			active = pm.activePairs()
			if len(active) > 0 {
				break
			}
			select {
			case <-pm.ctx.Done():
				return "", 0, pm.ctx.Err()
			case <-timer.C:
				return "", 0, ErrNoActivePairs
			case <-waitCh:
				active = pm.activePairs()
			}
		}
	}

	startIdx := int(pm.rrCounter.Add(1) % uint64(len(active)))
	best := active[startIdx]
	bestLoad := pm.engine.ActivePairLoad(best.ID)

	for i := 1; i < len(active); i++ {
		cand := active[(startIdx+i)%len(active)]
		load := pm.engine.ActivePairLoad(cand.ID)
		if load < bestLoad {
			best = cand
			bestLoad = load
		}
	}

	best.mu.RLock()
	b := best.batcher
	best.mu.RUnlock()
	maxPay := 4096
	if b != nil {
		maxPay = b.MaxPlainFramePayload()
	}
	return best.ID, maxPay, nil
}

// SendFrame implements mux.Carrier, routing frames to pairID if still ACTIVE, or transparently failing over!
func (pm *PoolManager) SendFrame(pairID string, f proto.Frame) (string, error) {
	if pairID != "" {
		if p := pm.findPair(pairID); p != nil {
			p.mu.RLock()
			st := p.state
			b := p.batcher
			p.mu.RUnlock()
			if st == StateActive && b != nil {
				b.Enqueue(f)
				return pairID, nil
			}
		}
	}

	// Sticky pair is no longer ACTIVE -> failover immediately to another ACTIVE pair!
	newPairID, _, err := pm.SelectPair()
	if err != nil {
		return "", err
	}
	if p := pm.findPair(newPairID); p != nil {
		p.mu.RLock()
		b := p.batcher
		p.mu.RUnlock()
		if b != nil {
			b.Enqueue(f)
			return newPairID, nil
		}
	}
	return "", ErrNoActivePairs
}

func (pm *PoolManager) findPair(id string) *AccountPair {
	for _, p := range pm.pairs {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (pm *PoolManager) activePairs() []*AccountPair {
	var out []*AccountPair
	for _, p := range pm.pairs {
		if p.State() == StateActive {
			out = append(out, p)
		}
	}
	return out
}

func (pm *PoolManager) wakeSupervisor() {
	select {
	case pm.superWake <- struct{}{}:
	default:
	}
}

func (pm *PoolManager) supervisorLoop() {
	defer pm.wg.Done()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	pm.reconcilePairs()
	for {
		select {
		case <-pm.ctx.Done():
			return
		case <-pm.superWake:
			pm.reconcilePairs()
		case <-ticker.C:
			pm.reconcilePairs()
		}
	}
}

func (pm *PoolManager) reconcilePairs() {
	now := time.Now()
	targetActive := pm.opts.Tuning.ActivePairs
	if targetActive > len(pm.pairs) {
		targetActive = len(pm.pairs)
	}

	inUse := 0
	var candidates []*AccountPair

	for _, p := range pm.pairs {
		p.mu.Lock()
		// Release expired FLOOD_WAIT cooldowns back to INIT reserve!
		if p.state == StateCooldown && !now.Before(p.cooldownUntil) {
			pm.logf("[POOL] %s вышел из FLOOD_WAIT cooldown -> возвращён в резерв (INIT)", p.ID)
			p.state = StateInit
			p.cooldownUntil = time.Time{}
		}

		switch p.state {
		case StateActive, StateCalling, StateRedialing:
			if p.workerRunning {
				inUse++
			} else {
				candidates = append(candidates, p)
			}
		case StateInit:
			if !p.workerRunning {
				candidates = append(candidates, p)
			}
		}
		p.mu.Unlock()
	}

	// Prioritize same-DC pairs first when promoting from reserve!
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].SameDC != candidates[j].SameDC {
			return candidates[i].SameDC
		}
		return candidates[i].ID < candidates[j].ID
	})

	needed := targetActive - inUse
	for i := 0; i < needed && i < len(candidates); i++ {
		p := candidates[i]
		p.mu.Lock()
		if p.workerRunning || p.state == StateDead || p.state == StateCooldown {
			p.mu.Unlock()
			continue
		}
		wctx, wcancel := context.WithCancel(pm.ctx)
		p.workerRunning = true
		p.stopWorker = wcancel
		if p.state == StateInit {
			p.state = StateCalling
		}
		p.mu.Unlock()

		pm.wg.Add(1)
		go pm.runPairLifecycle(wctx, p)
	}
}

func (pm *PoolManager) runPairLifecycle(ctx context.Context, p *AccountPair) {
	defer pm.wg.Done()
	defer func() {
		p.mu.Lock()
		p.workerRunning = false
		p.stopWorker = nil
		p.batcher = nil
		p.call = nil
		if p.state == StateCalling || p.state == StateRedialing || p.state == StateActive {
			p.state = StateInit
		}
		p.mu.Unlock()
		pm.wakeSupervisor()
	}()

	backoff := time.Second

	for ctx.Err() == nil {
		p.mu.Lock()
		if p.state != StateRedialing {
			p.state = StateCalling
		}
		p.mu.Unlock()

		callLabel := "аудиозвонок"
		if pm.opts.Tuning.IsVideoCall() {
			callLabel = "видеозвонок"
		}
		pm.logf("[POOL] %s: %s user_id=%d -> server_id=%d (DC%d)...",
			p.ID, callLabel, p.Client.UserID, p.Server.UserID, p.Server.DCID)

		dctx, dcancel := context.WithTimeout(ctx, 35*time.Second)
		call, err := pm.opts.CustomDialer.DialPair(dctx, p, func(wire []byte) {
			plain, err := pm.box.OpenPacket(wire)
			if err != nil {
				return
			}
			p.lastRxNs.Store(time.Now().UnixNano())
			p.rxPkts.Add(1)
			_ = pm.engine.HandlePacket(p.ID, plain, pm.reliable)
		})
		dcancel()

		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if pm.handlePairError(p, err) {
				// Entered COOLDOWN or DEAD -> exit worker so supervisor immediately promotes a reserve pair!
				return
			}
			// Transient error: if there is an idle INIT reserve pair available, yield to it immediately!
			if pm.hasIdleReserve() {
				pm.logf("[POOL] ⚠️ %s: ошибка звонка (%v) -> передаём эстафету резервной паре", p.ID, err)
				p.mu.Lock()
				p.state = StateInit
				p.lastErr = err.Error()
				p.mu.Unlock()
				return
			}
			p.mu.Lock()
			p.state = StateRedialing
			p.lastErr = err.Error()
			p.mu.Unlock()

			if kind, _ := tgtransport.ClassifyError(err); kind == tgtransport.ErrPrivacyRestricted {
				pm.logf("[POOL] ⚠️ %s: Telegram ограничил звонок (%v) — проверьте «Звонки: Все» в настройках приватности аккаунтов (повтор через 20s)", p.ID, err)
				backoff = 20 * time.Second
			} else {
				pm.logf("[POOL] ❌ %s: ошибка звонка: %v (повтор через %v)", p.ID, err, backoff)
			}

			if pm.opts.ProxyMgr != nil {
				if cur, ok := pm.opts.ProxyMgr.Current(); ok {
					pm.opts.ProxyMgr.ReportFailure(cur.Addr(), err.Error())
				}
			}

			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}

		backoff = time.Second
		effChunk := pm.opts.Tuning.MaxChunkBytes
		if learned := int(p.learnedMaxChunk.Load()); learned > 0 && learned < effChunk {
			effChunk = learned
		}
		batcher := mux.NewBatcher(mux.BatcherConfig{
			BatchInterval:     time.Duration(pm.opts.Tuning.BatchIntervalMs) * time.Millisecond,
			MaxChunkBytes:     effChunk,
			MaxPPS:            pm.opts.Tuning.MaxPPS,
			MaxInflight:       pm.opts.Tuning.MaxInflight,
			Box:               pm.box,
			Reliable:          pm.reliable,
			ClassifySendError: pm.classifyClientSendError,
			OnChunkShrunk: func(newMaxChunk int) {
				p.learnedMaxChunk.Store(int32(newMaxChunk))
			},
			SendSignaling: func(sctx context.Context, pkt []byte) error {
				return call.SendSignaling(sctx, pkt)
			},
			Logger: pm.opts.Logger,
			LogTag: fmt.Sprintf("[SEND %s]", p.ID),
		})

		// Enqueue v2 FrameHello BEFORE exposing pair as ACTIVE so it is ALWAYS the very first packet on the new call
		// and dynamically synchronizes our speed preset, video mode, and hybrid downlink toggle to the VPS server!
		helloPayload := proto.EncodeHelloPayload(proto.HelloPayload{
			ClusterID:            pm.clusterID,
			HasTuning:            true,
			HybridFileDownlink:   pm.opts.Tuning.HybridFileDownlink,
			VideoCall:            pm.opts.Tuning.IsVideoCall(),
			BatchIntervalMs:      uint16(pm.opts.Tuning.BatchIntervalMs),
			MaxChunkBytes:        uint32(effChunk),
			MaxPPS:               pm.opts.Tuning.MaxPPS,
			MaxInflight:          uint16(pm.opts.Tuning.MaxInflight),
			StreamWindowBytes:    uint32(pm.opts.Tuning.StreamWindowBytes),
			HybridThresholdBytes: uint32(pm.opts.Tuning.HybridThresholdBytes),
		})
		batcher.Enqueue(proto.Frame{
			Type:     proto.FrameHello,
			StreamID: 0,
			Payload:  helloPayload,
		})

		now := time.Now()
		p.lastRxNs.Store(now.UnixNano())
		p.mu.Lock()
		p.state = StateActive
		p.activeSince = now
		p.lastErr = ""
		p.call = call
		p.batcher = batcher
		p.mu.Unlock()

		pm.notifyActivePair()
		_ = pm.engine.Ping(p.ID)
		pm.reliable.TriggerImmediateRetransmit()

		pm.readyOnce.Do(func() { close(pm.firstReady) })
		pm.logf("[POOL] ✅ %s ACTIVE (DC%d, %s, inflight=%d, chunk=%dB, pps=%.0f)",
			p.ID, p.Client.DCID, callLabel, pm.opts.Tuning.MaxInflight, effChunk, pm.opts.Tuning.MaxPPS)

		// Run batcher until call drops, silent-drop watchdog triggers, lifetime rotation triggers, or fatal SendSignaling error.
		callCtx, cancelCall := context.WithCancel(ctx)
		errCh := make(chan error, 1)
		go func() {
			errCh <- batcher.Run(callCtx)
		}()

		var rotTimer <-chan time.Time
		if pm.opts.Tuning.CallMaxLifetimeSec > 0 {
			// Stagger rotation slightly so multiple pairs never rotate at the exact same second
			jitter := time.Duration(len(p.ID)*7) * time.Second
			t := time.NewTimer(time.Duration(pm.opts.Tuning.CallMaxLifetimeSec)*time.Second + jitter)
			rotTimer = t.C
			defer t.Stop()
		}

		watchdog := time.NewTicker(3 * time.Second)
		var runErr error
	callWaitLoop:
		for {
			select {
			case <-ctx.Done():
				watchdog.Stop()
				cancelCall()
				_ = call.Discard(context.Background())
				return
			case <-call.Done():
				runErr = errors.New("call discarded by server/peer")
				break callWaitLoop
			case <-rotTimer:
				pm.logf("[POOL] 🔄 %s: плановая ротация звонка через phone.discardCall", p.ID)
				runErr = nil
				break callWaitLoop
			case bErr := <-errCh:
				runErr = bErr
				break callWaitLoop
			case <-watchdog.C:
				// Detect one-way RX stalls / silent Telegram signaling drops within 12s (3 missed 4s pings)
				// so seamless redial completes well before Telegram app's ~30s disconnect timeout!
				sinceRx := time.Since(time.Unix(0, p.lastRxNs.Load()))
				if sinceRx > 12*time.Second {
					bd := batcher.Diagnostics()
					ad := pm.reliable.Diagnostics()
					pm.logf("[WATCHDOG] ⚠️ %s: нет входящих от сервера %.1fс (RX_pkts=%d, TX_pkts=%d, errs=%d, ARQ_inf=%d, chunk=%dБ) — перезвон!",
						p.ID, sinceRx.Seconds(), p.rxPkts.Load(), bd.SentPkts, bd.SendErrs, ad.Inflight, bd.CurMaxChunk)
					runErr = fmt.Errorf("silent RX stall (no signaling RX for %.0fs)", sinceRx.Seconds())
					break callWaitLoop
				}
			}
		}
		watchdog.Stop()
		cancelCall()

		// Mark pair non-active BEFORE draining batcher so new writes go elsewhere
		p.mu.Lock()
		p.state = StateRedialing
		p.batcher = nil
		p.call = nil
		p.mu.Unlock()

		// Cleanly hang up via phone.discardCall
		_ = call.Discard(context.Background())

		// If the call died from an underlying MTProto transport/waitSession disconnect, drop the stale AccountNode
		// so the next redial opens a brand new clean TCP/Fake-TLS socket through MTProxy!
		if runErr != nil && isTransportDisconnectErr(runErr) {
			if ld, ok := pm.opts.CustomDialer.(*liveTGNodeDialer); ok {
				pm.logf("[POOL] 🔄 %s: сброс подвисшего MTProto-сокета перед перезвоном (%v)", p.ID, runErr)
				ld.dropNode(p.ID, nil)
			}
		}

		// Re-route any unsent frames from this pair's batcher onto another ACTIVE pair!
		unsent := batcher.DrainRemaining()
		if len(unsent) > 0 {
			go func(frames []proto.Frame) {
				for _, f := range frames {
					if f.Type == proto.FrameHello {
						continue
					}
					_, _ = pm.SendFrame("", f)
				}
			}(unsent)
		}

		if runErr != nil {
			if pm.handlePairError(p, runErr) {
				return
			}
			// If a healthy standby pair exists, yield immediately so standby promotes with zero delay!
			if pm.hasIdleReserve() {
				p.mu.Lock()
				p.state = StateInit
				p.lastErr = runErr.Error()
				p.mu.Unlock()
				return
			}
			pm.logf("[POOL] %s: обрыв звонка (%v), автоперезвон...", p.ID, runErr)
		}
	}
}

func (pm *PoolManager) hasIdleReserve() bool {
	for _, p := range pm.pairs {
		p.mu.RLock()
		idle := p.state == StateInit && !p.workerRunning
		p.mu.RUnlock()
		if idle {
			return true
		}
	}
	return false
}

// handlePairError transitions p to COOLDOWN or DEAD if applicable and wakes supervisor to promote a reserve pair.
func (pm *PoolManager) handlePairError(p *AccountPair, err error) bool {
	kind, waitDur := tgtransport.ClassifyError(err)
	switch kind {
	case tgtransport.ErrFloodWait:
		if waitDur <= 0 {
			waitDur = 30 * time.Second
		}
		p.mu.Lock()
		p.state = StateCooldown
		p.cooldownUntil = time.Now().Add(waitDur)
		p.lastErr = fmt.Sprintf("FLOOD_WAIT_%d", int(waitDur.Seconds()))
		p.mu.Unlock()
		pm.logf("[POOL] ⏳ %s получил FLOOD_WAIT на %v -> статус COOLDOWN, активируем резерв!", p.ID, waitDur)
		pm.wakeSupervisor()
		return true

	case tgtransport.ErrPeerFlood:
		if waitDur <= 0 {
			waitDur = 2 * time.Minute
		}
		p.mu.Lock()
		p.state = StateCooldown
		p.cooldownUntil = time.Now().Add(waitDur)
		p.lastErr = "PEER_FLOOD: спамблок Telegram — нажмите «Подружить все аккаунты» или смените аккаунт"
		p.mu.Unlock()
		pm.logf("[POOL] ⏳ %s: спамблок Telegram (PEER_FLOOD) -> пауза %v, активируем резерв! Нажмите «Подружить все аккаунты» (взаимные контакты) или добавьте другой аккаунт.", p.ID, waitDur)
		pm.wakeSupervisor()
		return true

	case tgtransport.ErrAccountDead:
		p.mu.Lock()
		p.state = StateDead
		p.lastErr = err.Error()
		p.mu.Unlock()
		pm.logf("[POOL] ☠️ %s заблокирован/недействителен (%v) -> статус DEAD, активируем резерв!", p.ID, err)
		pm.wakeSupervisor()
		return true

	default:
		return false
	}
}

func (pm *PoolManager) pingKeepaliveLoop() {
	defer pm.wg.Done()
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-pm.ctx.Done():
			return
		case <-ticker.C:
			for _, p := range pm.activePairs() {
				_ = pm.engine.Ping(p.ID)
			}
		}
	}
}

func (pm *PoolManager) diagLoop() {
	defer pm.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	var prevRxBytes, prevTxBytes int64
	for {
		select {
		case <-pm.ctx.Done():
			return
		case <-ticker.C:
			active := pm.activePairs()
			if len(active) == 0 {
				continue
			}
			curRx := pm.engine.BytesRx.Load()
			curTx := pm.engine.BytesTx.Load()
			dRx := curRx - prevRxBytes
			dTx := curTx - prevTxBytes
			prevRxBytes = curRx
			prevTxBytes = curTx

			ad := pm.reliable.Diagnostics()
			streams, winZero, ooo := pm.engine.DiagSummary()
			bpTag := ""
			if ad.Backpressured {
				bpTag = "!"
			}
			for _, p := range active {
				p.mu.RLock()
				b := p.batcher
				p.mu.RUnlock()
				if b == nil {
					continue
				}
				bd := b.Diagnostics()
				lastRxSec := time.Since(time.Unix(0, p.lastRxNs.Load())).Seconds()
				pm.logf("[DIAG] %s | ↓%dКБ ↑%dКБ (10с) | RX_pkts=%d (last=%.1fс) | TX_pkts=%d (err=%d) | RTT=%dмс | ARQ(inf=%d%s retx=%d dup=%d exp=%d rcv=%d sack=%x) | Batch(q=%dБ chunk=%dБ pps=%.1f inf=%d/%d) | Str=%d(win0=%d ooo=%d)",
					p.ID, dRx/1024, dTx/1024, p.rxPkts.Load(), lastRxSec, bd.SentPkts, bd.SendErrs,
					pm.engine.LastRTTMillis.Load(), ad.Inflight, bpTag, ad.Retransmits, ad.Duplicates, ad.Expired, ad.RcvNext, ad.SackMask,
					bd.QueuedBytes, bd.CurMaxChunk, bd.CurPPS, bd.InflightCur, bd.InflightMax, streams, winZero, ooo)
			}
		}
	}
}

func (pm *PoolManager) handleHybridFileRef(pairID string, ref proto.FileRefPayload) {
	p := pm.findPair(pairID)
	var call CallHandle
	if p != nil {
		p.mu.RLock()
		call = p.call
		p.mu.RUnlock()
	}
	if call == nil {
		for _, ap := range pm.activePairs() {
			ap.mu.RLock()
			if ap.call != nil {
				call = ap.call
			}
			ap.mu.RUnlock()
			if call != nil {
				break
			}
		}
	}
	if call == nil || (call.API() == nil && call.Client() == nil) {
		return
	}

	// Prefer client-owned FileReference from UpdateNewMessage if already received!
	if localRef := call.LookupFileRef(ref.DocID); len(localRef) > 0 {
		ref.FileReference = localRef
	}

	dctx, cancel := context.WithTimeout(pm.ctx, 45*time.Second)
	defer cancel()
	cipherBlob, err := tgtransport.DownloadHybridBlock(dctx, call.Client(), call.API(), ref)
	if err != nil {
		// Brief retry in case UpdateNewMessage with client's FileReference arrived right after FrameFileRef
		time.Sleep(180 * time.Millisecond)
		if localRef := call.LookupFileRef(ref.DocID); len(localRef) > 0 {
			ref.FileReference = localRef
			cipherBlob, err = tgtransport.DownloadHybridBlock(dctx, call.Client(), call.API(), ref)
		}
		if err != nil {
			pm.logf("[HYBRID] upload.getFile failed (doc=%d): %v", ref.DocID, err)
			return
		}
	}
	plainBatch, err := pm.box.OpenFileBlock(cipherBlob, ref.Nonce)
	if err != nil {
		pm.logf("[HYBRID] OpenFileBlock auth failed: %v", err)
		return
	}
	_ = pm.engine.HandleBatch(pairID, plainBatch)
}

// Snapshot returns live counts (Active, Standby, Cooldown, Dead), proxy status, RTT, and byte counters.
func (pm *PoolManager) Snapshot() Snapshot {
	now := time.Now()
	snap := Snapshot{
		Total:       len(pm.pairs),
		CallMode:    pm.opts.Tuning.CallMode,
		TunnelRTTMs: pm.engine.LastRTTMillis.Load(),
		BytesTx:     pm.engine.BytesTx.Load(),
		BytesRx:     pm.engine.BytesRx.Load(),
		Pairs:       make([]PairStatusSnapshot, 0, len(pm.pairs)),
	}
	if pm.opts.ProxyMgr != nil {
		if cur, ok := pm.opts.ProxyMgr.Current(); ok {
			snap.ActiveProxy = fmt.Sprintf("%s (%s)", cur.Addr(), cur.ModeLabel())
			snap.ProxyRTTMs = pm.opts.ProxyMgr.CurrentRTTMillis()
		}
	}

	for _, p := range pm.pairs {
		p.mu.RLock()
		st := p.state
		cdRem := 0
		if st == StateCooldown && p.cooldownUntil.After(now) {
			cdRem = int(p.cooldownUntil.Sub(now).Seconds()) + 1
		}
		actDur := 0
		if st == StateActive && !p.activeSince.IsZero() {
			actDur = int(now.Sub(p.activeSince).Seconds())
		}
		lastErr := p.lastErr
		p.mu.RUnlock()

		switch st {
		case StateActive:
			snap.Active++
		case StateCalling, StateRedialing:
			snap.Calling++
			snap.Standby++
		case StateInit:
			snap.Standby++
		case StateCooldown:
			snap.Cooldown++
		case StateDead:
			snap.Dead++
		}

		snap.Pairs = append(snap.Pairs, PairStatusSnapshot{
			ID:                   p.ID,
			ClientUserID:         p.Client.UserID,
			ClientUsername:       p.Client.Username,
			ServerUserID:         p.Server.UserID,
			ServerUsername:       p.Server.Username,
			DCID:                 p.Client.DCID,
			SameDC:               p.SameDC,
			State:                st,
			CooldownRemainingSec: cdRem,
			ActiveDurationSec:    actDur,
			ActiveStreams:        pm.engine.ActivePairLoad(p.ID),
			LastError:            lastErr,
		})
	}
	return snap
}

func (pm *PoolManager) logf(format string, args ...interface{}) {
	if pm.opts.Logger != nil {
		pm.opts.Logger.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

// ─── Production MTProto Node Dialer ───

type liveCallHandle struct {
	sess *tgtransport.CallSession
	node *tgtransport.AccountNode
	api  *tg.Client
}

func (h *liveCallHandle) SendSignaling(ctx context.Context, data []byte) error {
	return h.sess.SendSignaling(ctx, data)
}
func (h *liveCallHandle) Discard(ctx context.Context) error { return h.sess.Discard(ctx) }
func (h *liveCallHandle) Done() <-chan struct{}             { return h.sess.Done() }
func (h *liveCallHandle) API() *tg.Client                   { return h.api }
func (h *liveCallHandle) Client() *telegram.Client {
	if h.node != nil {
		return h.node.Client()
	}
	return nil
}
func (h *liveCallHandle) LookupFileRef(docID int64) []byte {
	if h.node != nil {
		return h.node.LookupFileReference(docID)
	}
	return nil
}
func (h *liveCallHandle) UploadHybridBlock(ctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error) {
	return h.sess.UploadHybridBlock(ctx, cipherBlob, nonce)
}

type liveNodeHolder struct {
	node   *tgtransport.AccountNode
	cancel context.CancelFunc
	errCh  chan error
}

type liveTGNodeDialer struct {
	pm    *PoolManager
	mu    sync.Mutex
	nodes map[string]*liveNodeHolder
}

func (d *liveTGNodeDialer) dropNode(pairID string, target *liveNodeHolder) {
	d.mu.Lock()
	if cur, ok := d.nodes[pairID]; ok && (target == nil || cur == target) {
		delete(d.nodes, pairID)
		cur.cancel()
	}
	d.mu.Unlock()
}

func isTransportDisconnectErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, tok := range []string{
		"eof",
		"closed",
		"reset",
		"broken pipe",
		"deadline exceeded",
		"timeout",
		"mtproxy",
		"canceled",
		"connection refused",
		"unreachable",
		"no such host",
		"engine",
		"waitsession",
		"silent rx stall",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func (d *liveTGNodeDialer) getOrStartNode(ctx context.Context, pair *AccountPair) (*tgtransport.AccountNode, *liveNodeHolder, error) {
	d.mu.Lock()
	if h, ok := d.nodes[pair.ID]; ok {
		select {
		case err := <-h.errCh:
			// Node exited previously -> recreate
			h.cancel()
			delete(d.nodes, pair.ID)
			if err != nil {
				kind, _ := tgtransport.ClassifyError(err)
				if kind == tgtransport.ErrAccountDead || kind == tgtransport.ErrFloodWait {
					d.mu.Unlock()
					return nil, nil, err
				}
			}
		default:
			node := h.node
			d.mu.Unlock()
			select {
			case <-node.Ready():
				return node, h, nil
			case err := <-h.errCh:
				d.dropNode(pair.ID, h)
				if err == nil {
					err = errors.New("MTProto client exited before ready")
				}
				return nil, nil, err
			case <-ctx.Done():
				d.dropNode(pair.ID, h)
				return nil, nil, ctx.Err()
			}
		}
	}

	var resolver dcs.Resolver
	if d.pm.opts.ProxyMgr != nil {
		resolver = d.pm.opts.ProxyMgr.DynamicResolver(nil)
	}
	node, err := tgtransport.NewAccountNode(tgtransport.NodeOptions{
		Account:         pair.Client,
		PersistSession:  d.pm.opts.PersistSessions,
		FallbackAPIID:   d.pm.opts.APIID,
		FallbackAPIHash: d.pm.opts.APIHash,
		Resolver:        resolver,
		OnTransportDrop: func(dropErr error) {
			pair.mu.RLock()
			b := pair.batcher
			pair.mu.RUnlock()
			if b != nil {
				b.NotifyTransportDrop(dropErr)
			}
		},
		Logger: d.pm.opts.Logger,
	})
	if err != nil {
		d.mu.Unlock()
		return nil, nil, err
	}

	nctx, ncancel := context.WithCancel(d.pm.ctx)
	h := &liveNodeHolder{
		node:   node,
		cancel: ncancel,
		errCh:  make(chan error, 1),
	}
	d.nodes[pair.ID] = h
	d.mu.Unlock()

	go func() {
		h.errCh <- node.Run(nctx)
	}()

	select {
	case <-node.Ready():
		// Refresh Client metadata (UserID, DCID)
		acc := node.Account()
		pair.mu.Lock()
		if acc.UserID != 0 {
			pair.Client.UserID = acc.UserID
		}
		if acc.DCID != 0 {
			pair.Client.DCID = acc.DCID
		}
		pair.mu.Unlock()
		return node, h, nil
	case err := <-h.errCh:
		d.dropNode(pair.ID, h)
		if err == nil {
			err = errors.New("MTProto client stopped unexpectedly")
		}
		return nil, nil, err
	case <-ctx.Done():
		d.dropNode(pair.ID, h)
		return nil, nil, ctx.Err()
	}
}

func (d *liveTGNodeDialer) DialPair(ctx context.Context, pair *AccountPair, onSignaling func(data []byte)) (CallHandle, error) {
	node, holder, err := d.getOrStartNode(ctx, pair)
	if err != nil {
		return nil, err
	}
	sess, err := node.DialCall(ctx, pair.Server, d.pm.opts.Tuning.IsVideoCall(), onSignaling)
	if err != nil {
		// If the MTProto connection/proxy broke underneath this node, drop it so next attempt gets a fresh socket!
		if isTransportDisconnectErr(err) {
			d.dropNode(pair.ID, holder)
		}
		return nil, err
	}
	return &liveCallHandle{sess: sess, node: node, api: node.API()}, nil
}

func (d *liveTGNodeDialer) closeAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, h := range d.nodes {
		h.cancel()
		delete(d.nodes, k)
	}
}

// ─── Server-Side Multi-Account Farm (ServerPool) ───

// ServerPoolOptions configures the VPS server daemon account pool.
type ServerPoolOptions struct {
	PSK              string
	APIID            int
	APIHash          string
	Sessions         []tgsession.AccountSession
	KnownClientPeers []tgsession.ServerPeer
	AllowedClientIDs []int64
	Tuning           tgsession.PoolTuning
	ProxyLink        string
	Logger           *log.Logger
}

type serverCluster struct {
	id       uint64
	engine   *mux.Engine
	reliable *mux.ReliableLink
	ctx      context.Context
	cancel   context.CancelFunc

	mu              sync.RWMutex
	pairs           map[string]*serverCallSlot
	slotCh          chan struct{}
	rr              atomic.Uint64
	lastSeen        atomic.Int64
	learnedMaxChunk atomic.Int32
}

type serverCallSlot struct {
	id           string
	peerUserID   int64
	video        bool
	lastRxNs     atomic.Int64
	rxPkts       atomic.Int64
	helloApplied atomic.Bool
	call         *tgtransport.CallSession
	batcher      *mux.Batcher
	cancel       context.CancelFunc
}

func (sc *serverCluster) notifySlotLocked() {
	if sc.slotCh != nil {
		close(sc.slotCh)
	}
	sc.slotCh = make(chan struct{})
}

func (sc *serverCluster) pickBestSlotLocked() *serverCallSlot {
	var best *serverCallSlot
	var newestRx int64 = -1
	for _, slot := range sc.pairs {
		rx := slot.lastRxNs.Load()
		if best == nil || rx > newestRx {
			best = slot
			newestRx = rx
		}
	}
	return best
}

func (sc *serverCluster) SelectPair() (string, int, error) {
	sc.mu.RLock()
	if len(sc.pairs) > 0 {
		ids := make([]string, 0, len(sc.pairs))
		for id := range sc.pairs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		pick := ids[int(sc.rr.Add(1)%uint64(len(ids)))]
		slot := sc.pairs[pick]
		sc.mu.RUnlock()
		return pick, slot.batcher.MaxPlainFramePayload(), nil
	}
	waitCh := sc.slotCh
	sc.mu.RUnlock()

	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-sc.ctx.Done():
			return "", 0, sc.ctx.Err()
		case <-timer.C:
			return "", 0, ErrNoActivePairs
		case <-waitCh:
			sc.mu.RLock()
			if len(sc.pairs) > 0 {
				slot := sc.pickBestSlotLocked()
				sc.mu.RUnlock()
				return slot.id, slot.batcher.MaxPlainFramePayload(), nil
			}
			waitCh = sc.slotCh
			sc.mu.RUnlock()
		}
	}
}

func (sc *serverCluster) SendFrame(pairID string, f proto.Frame) (string, error) {
	sc.mu.RLock()
	if slot, ok := sc.pairs[pairID]; ok {
		sc.mu.RUnlock()
		slot.batcher.Enqueue(f)
		return pairID, nil
	}
	if fallback := sc.pickBestSlotLocked(); fallback != nil {
		sc.mu.RUnlock()
		fallback.batcher.Enqueue(f)
		return fallback.id, nil
	}
	waitCh := sc.slotCh
	sc.mu.RUnlock()

	// Wait up to 15s for the client's redialed call to attach so 1-pair redials NEVER kill server TCP streams!
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-sc.ctx.Done():
			return "", sc.ctx.Err()
		case <-timer.C:
			return "", ErrNoActivePairs
		case <-waitCh:
			sc.mu.RLock()
			if slot, ok := sc.pairs[pairID]; ok {
				sc.mu.RUnlock()
				slot.batcher.Enqueue(f)
				return pairID, nil
			}
			if fallback := sc.pickBestSlotLocked(); fallback != nil {
				sc.mu.RUnlock()
				fallback.batcher.Enqueue(f)
				return fallback.id, nil
			}
			waitCh = sc.slotCh
			sc.mu.RUnlock()
		}
	}
}

func (sc *serverCluster) sendRawPacket(pkt []byte, isRetransmit bool) error {
	sc.mu.RLock()
	var best *serverCallSlot
	var newestRx int64 = -1
	for _, slot := range sc.pairs {
		rx := slot.lastRxNs.Load()
		if best == nil || rx > newestRx {
			best = slot
			newestRx = rx
		}
	}
	sc.mu.RUnlock()
	if best == nil {
		return ErrNoActivePairs
	}
	best.batcher.EnqueueRawPriority(pkt, isRetransmit)
	return nil
}

// ServerPool manages all server-side Telegram sessions and routes incoming client calls into per-device mux clusters.
type ServerPool struct {
	opts     ServerPoolOptions
	box      *crypto.Box
	resolver dcs.Resolver

	mu       sync.Mutex
	clusters map[uint64]*serverCluster
	nodes    []*tgtransport.AccountNode

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewServerPool initializes the server-side account pool.
func NewServerPool(parentCtx context.Context, opts ServerPoolOptions) (*ServerPool, error) {
	opts.Tuning.Normalize()
	box, err := crypto.NewBox(opts.PSK, 16)
	if err != nil {
		return nil, err
	}
	var resolver dcs.Resolver
	if opts.ProxyLink != "" {
		pcfg, err := mtproxy.ParseLink(opts.ProxyLink)
		if err != nil {
			return nil, err
		}
		resolver, err = pcfg.Resolver(nil)
		if err != nil {
			return nil, err
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	sp := &ServerPool{
		opts:     opts,
		box:      box,
		resolver: resolver,
		clusters: make(map[uint64]*serverCluster),
		ctx:      ctx,
		cancel:   cancel,
	}
	return sp, nil
}

// Run starts all configured server Telegram sessions and supervises them with automatic FLOOD_WAIT backoff.
func (sp *ServerPool) Run() error {
	if len(sp.opts.Sessions) == 0 {
		sp.logf("[SERVER] ⚠️ В конфиге пока 0 серверных сессий — демон запущен в режиме ожидания добавления аккаунтов.")
		<-sp.ctx.Done()
		return sp.ctx.Err()
	}

	allowMap := make(map[int64]bool, len(sp.opts.AllowedClientIDs))
	for _, id := range sp.opts.AllowedClientIDs {
		if id != 0 {
			allowMap[id] = true
		}
	}

	sp.wg.Add(1)
	go sp.gcIdleClustersLoop()

	for i := range sp.opts.Sessions {
		acc := sp.opts.Sessions[i]
		sp.wg.Add(1)
		go sp.superviseServerAccount(i+1, acc, allowMap)
	}

	<-sp.ctx.Done()
	sp.closeAllClusters()
	sp.wg.Wait()
	return sp.ctx.Err()
}

// Close shuts down the ServerPool cleanly, discarding active calls.
func (sp *ServerPool) Close() {
	sp.cancel()
}

func (sp *ServerPool) superviseServerAccount(idx int, acc tgsession.AccountSession, allowMap map[int64]bool) {
	defer sp.wg.Done()
	backoff := 2 * time.Second

	for sp.ctx.Err() == nil {
		node, err := tgtransport.NewAccountNode(tgtransport.NodeOptions{
			Account:          acc,
			PersistSession:   acc.FilePath() != "",
			FallbackAPIID:    sp.opts.APIID,
			FallbackAPIHash:  sp.opts.APIHash,
			Resolver:         sp.resolver,
			AllowedClientIDs: allowMap,
			OnIncomingCall:   sp.handleIncomingCall,
			Logger:           sp.opts.Logger,
		})
		if err != nil {
			sp.logf("[SERVER] Аккаунт #%d (%s) init error: %v", idx, acc.Name, err)
			return
		}

		go func() {
			select {
			case <-node.Ready():
				a := node.Account()
				sp.logf("[SERVER] ✅ Серверный аккаунт #%d готов к приёму звонков: user_id=%d | DC%d | @%s",
					idx, a.UserID, a.DCID, a.Username)
				sp.syncServerAccountContacts(node, a)
			case <-sp.ctx.Done():
			}
		}()

		err = node.Run(sp.ctx)
		if sp.ctx.Err() != nil {
			return
		}

		kind, wait := tgtransport.ClassifyError(err)
		switch kind {
		case tgtransport.ErrAccountDead:
			sp.logf("[SERVER] ☠️ Серверный аккаунт #%d (%s) DEAD: %v — выведен из пула", idx, acc.Name, err)
			return
		case tgtransport.ErrFloodWait:
			if wait < 5*time.Second {
				wait = 30 * time.Second
			}
			sp.logf("[SERVER] ⏳ Серверный аккаунт #%d FLOOD_WAIT на %v...", idx, wait)
			select {
			case <-sp.ctx.Done():
				return
			case <-time.After(wait):
			}
		default:
			sp.logf("[SERVER] 🔄 Серверный аккаунт #%d переподключение через %v (%v)", idx, backoff, err)
			select {
			case <-sp.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}
}

func (sp *ServerPool) syncServerAccountContacts(node *tgtransport.AccountNode, self tgsession.AccountSession) {
	type targetEntry struct {
		peer       tgsession.ServerPeer
		openDialog bool
	}
	var targets []targetEntry
	seen := make(map[string]bool)
	addTarget := func(p tgsession.ServerPeer, openDialog bool) {
		if self.UserID != 0 && p.UserID == self.UserID {
			return
		}
		if p.UserID == 0 && strings.TrimSpace(p.Username) == "" && strings.TrimSpace(p.Phone) == "" {
			return
		}
		key := fmt.Sprintf("u:%d|n:%s|p:%s", p.UserID, strings.ToLower(strings.TrimPrefix(p.Username, "@")), strings.TrimPrefix(p.Phone, "+"))
		if p.UserID != 0 {
			key = fmt.Sprintf("id:%d", p.UserID)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, targetEntry{peer: p, openDialog: openDialog})
	}

	// 1. Add all other server accounts to contacts
	for _, s := range sp.opts.Sessions {
		addTarget(tgsession.ServerPeer{
			Name:     s.Name,
			UserID:   s.UserID,
			Username: s.Username,
			Phone:    s.Phone,
			DCID:     s.DCID,
		}, false)
	}
	// 2. Add all registered client accounts to contacts (+ open silent dialog if empty to lift client PEER_FLOOD!)
	for _, cp := range sp.opts.KnownClientPeers {
		addTarget(cp, true)
	}

	if len(targets) == 0 {
		return
	}

	addedCount := 0
	for i, t := range targets {
		if sp.ctx.Err() != nil {
			return
		}
		if i > 0 {
			select {
			case <-sp.ctx.Done():
				return
			case <-time.After(1200 * time.Millisecond):
			}
		}
		cctx, cancel := context.WithTimeout(sp.ctx, 15*time.Second)
		res := tgtransport.EnsurePeerContact(cctx, node.API(), self.UserID, t.peer, t.openDialog)
		cancel()
		if res.Error != "" {
			sp.logf("[CONTACTS] ⚠️ Сервер %s -> %s: %s", self.Name, res.TargetLabel, res.Error)
		} else if res.Added || res.DialogOpened {
			addedCount++
			sp.logf("[CONTACTS] ✅ Сервер %s <-> %s (added=%v, mutual=%v, dialog=%v)",
				self.Name, res.TargetLabel, res.Added, res.Mutual, res.DialogOpened)
		}
	}
	if addedCount > 0 {
		sp.logf("[CONTACTS] Сервер %s: синхронизировано контактов: %d/%d", self.Name, addedCount, len(targets))
	}
}

func (sp *ServerPool) classifyServerSendError(err error) (mux.SendErrorAction, time.Duration) {
	kind, wait := tgtransport.ClassifyError(err)
	switch kind {
	case tgtransport.ErrFloodWait:
		if wait <= 8*time.Second {
			return mux.SendErrThrottle, wait
		}
		return mux.SendErrFatal, wait
	case tgtransport.ErrChunkTooLarge:
		return mux.SendErrChunkTooLarge, 0
	case tgtransport.ErrCallDropped, tgtransport.ErrAccountDead, tgtransport.ErrPeerFlood:
		return mux.SendErrFatal, wait
	default:
		return mux.SendErrTransient, 0
	}
}

func (sp *ServerPool) handleIncomingCall(call *tgtransport.CallSession, setHandler func(onData func([]byte))) {
	slotID := fmt.Sprintf("call-%d", call.CallID)
	sctx, scancel := context.WithCancel(sp.ctx)

	maxInflight := sp.opts.Tuning.MaxInflight
	if call.Video && maxInflight < 5 {
		maxInflight = 5
	}

	var boundCluster atomic.Pointer[serverCluster]

	batcher := mux.NewBatcher(mux.BatcherConfig{
		BatchInterval:        time.Duration(sp.opts.Tuning.BatchIntervalMs) * time.Millisecond,
		MaxChunkBytes:        sp.opts.Tuning.MaxChunkBytes,
		MaxPPS:               sp.opts.Tuning.MaxPPS,
		MaxInflight:          maxInflight,
		Box:                  sp.box,
		ClassifySendError:    sp.classifyServerSendError,
		OnChunkShrunk: func(newMaxChunk int) {
			if cl := boundCluster.Load(); cl != nil {
				cur := int(cl.learnedMaxChunk.Load())
				if cur == 0 || newMaxChunk < cur {
					cl.learnedMaxChunk.Store(int32(newMaxChunk))
				}
			}
		},
		HybridEnabled:        sp.opts.Tuning.HybridFileDownlink,
		HybridThresholdBytes: sp.opts.Tuning.HybridThresholdBytes,
		HybridUpload: func(uctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error) {
			return call.UploadHybridBlock(uctx, cipherBlob, nonce)
		},
		SendSignaling: func(wctx context.Context, pkt []byte) error {
			return call.SendSignaling(wctx, pkt)
		},
		Logger: sp.opts.Logger,
		LogTag: fmt.Sprintf("[SRV-SEND %s]", slotID),
	})

	slot := &serverCallSlot{
		id:         slotID,
		peerUserID: call.PeerUserID,
		video:      call.Video,
		call:       call,
		batcher:    batcher,
		cancel:     scancel,
	}
	slot.lastRxNs.Store(time.Now().UnixNano())

	// Fallback cluster ID = PeerUserID until FrameHello arrives
	defaultClusterID := uint64(call.PeerUserID)

	setHandler(func(wire []byte) {
		plain, err := sp.box.OpenPacket(wire)
		if err != nil {
			return
		}
		nowNs := time.Now().UnixNano()
		slot.lastRxNs.Store(nowNs)
		slot.rxPkts.Add(1)

		// Auto-detect ARQ v2 ReliablePacket vs legacy v1 batch for seamless backwards compatibility!
		relPkt, isV2, err := proto.DecodeReliablePacket(plain)
		if err != nil {
			return
		}

		var frames []proto.Frame
		if isV2 {
			if len(relPkt.Body) > 0 {
				frames, err = proto.DecodeBatch(relPkt.Body)
				if err != nil {
					return
				}
			}
		} else {
			frames, err = proto.DecodeBatch(plain)
			if err != nil {
				return
			}
		}

		var regular []proto.Frame
		var negotiatedHello *proto.HelloPayload
		for _, f := range frames {
			if f.Type == proto.FrameHello && len(f.Payload) >= 8 {
				if h, herr := proto.DecodeHelloPayload(f.Payload); herr == nil && h.ClusterID != 0 {
					cl := sp.attachSlotToCluster(h.ClusterID, slot, boundCluster.Load())
					boundCluster.Store(cl)
					if h.HasTuning {
						cp := h
						negotiatedHello = &cp
					}
				}
				continue
			}
			regular = append(regular, f)
		}

		cl := boundCluster.Load()
		if cl == nil {
			cl = sp.attachSlotToCluster(defaultClusterID, slot, nil)
			boundCluster.Store(cl)
		}
		cl.lastSeen.Store(nowNs)

		// CRITICAL: Apply FrameHello tuning and TriggerImmediateRetransmit AT MOST ONCE per call!
		// Otherwise ARQ duplicate retransmits of FrameHello would overwrite shrunk curMaxChunk back to an oversized value!
		applyOnce := false
		if negotiatedHello != nil && slot.helloApplied.CompareAndSwap(false, true) {
			applyOnce = true
			effChunk := int(negotiatedHello.MaxChunkBytes)
			if learned := int(cl.learnedMaxChunk.Load()); learned > 0 && effChunk > learned {
				effChunk = learned
			}
			effInflight := int(negotiatedHello.MaxInflight)
			if effInflight > 8 {
				effInflight = 8
			}
			slot.batcher.ApplyTuning(
				time.Duration(negotiatedHello.BatchIntervalMs)*time.Millisecond,
				effChunk,
				negotiatedHello.MaxPPS,
				effInflight,
				negotiatedHello.HybridFileDownlink,
				int(negotiatedHello.HybridThresholdBytes),
			)
			if negotiatedHello.StreamWindowBytes >= 64*1024 {
				cl.engine.SetStreamWindow(int(negotiatedHello.StreamWindowBytes))
			}
			sp.logf("[SERVER] ⚡ Звонок %s принял параметры клиента: batch=%dмс chunk=%dБ (запрошено %dБ) pps=%.1f inflight=%d win=%dКБ hybrid=%v",
				slotID, negotiatedHello.BatchIntervalMs, effChunk, negotiatedHello.MaxChunkBytes, negotiatedHello.MaxPPS,
				effInflight, negotiatedHello.StreamWindowBytes/1024, negotiatedHello.HybridFileDownlink)
		}

		if isV2 {
			slot.batcher.SetReliable(cl.reliable)
			if !cl.reliable.AcceptIncoming(relPkt) {
				return // pure ACK or duplicate retransmission
			}
			if applyOnce {
				cl.reliable.TriggerImmediateRetransmit()
			}
		}

		if len(regular) > 0 {
			cl.engine.HandleFrames(slotID, regular)
		}
	})

	callKind := "аудио"
	if call.Video {
		callKind = "видео"
	}
	sp.logf("[SERVER] ✅ Звонок %s активен (client=%d, режим=%s, inflight=%d)", slotID, call.PeerUserID, callKind, maxInflight)

	go func() {
		errCh := make(chan error, 1)
		go func() {
			errCh <- batcher.Run(sctx)
		}()

		diagTicker := time.NewTicker(15 * time.Second)
		defer diagTicker.Stop()

		var endReason string
	srvWaitLoop:
		for {
			select {
			case <-sp.ctx.Done():
				endReason = "server shutdown"
				break srvWaitLoop
			case <-call.Done():
				endReason = "discarded by peer/superseded"
				break srvWaitLoop
			case bErr := <-errCh:
				if bErr != nil {
					endReason = bErr.Error()
				} else {
					endReason = "batcher stopped"
				}
				break srvWaitLoop
			case <-diagTicker.C:
				cl := boundCluster.Load()
				if cl == nil {
					continue
				}
				bd := batcher.Diagnostics()
				ad := cl.reliable.Diagnostics()
				streams, winZero, ooo := cl.engine.DiagSummary()
				lastRxSec := time.Since(time.Unix(0, slot.lastRxNs.Load())).Seconds()
				bpTag := ""
				if ad.Backpressured {
					bpTag = "!"
				}
				sp.logf("[SRV-DIAG] %s | RX_pkts=%d (last=%.1fс) | TX_pkts=%d (err=%d) | ARQ(inf=%d%s retx=%d dup=%d exp=%d rcv=%d sack=%x) | Batch(q=%dБ bulk=%dБ chunk=%dБ pps=%.1f inf=%d/%d) | Str=%d(win0=%d ooo=%d)",
					slotID, slot.rxPkts.Load(), lastRxSec, bd.SentPkts, bd.SendErrs,
					ad.Inflight, bpTag, ad.Retransmits, ad.Duplicates, ad.Expired, ad.RcvNext, ad.SackMask,
					bd.QueuedBytes, bd.BulkBytes, bd.CurMaxChunk, bd.CurPPS, bd.InflightCur, bd.InflightMax, streams, winZero, ooo)
			}
		}
		scancel()
		_ = call.Discard(context.Background())

		if cl := boundCluster.Load(); cl != nil {
			cl.mu.Lock()
			delete(cl.pairs, slotID)
			cl.mu.Unlock()

			// Drain any frames that were queued in this call's batcher before ARQ wrapping and
			// seamlessly re-inject them into the cluster (waiting up to 15s for the client's redialed call)!
			unsent := batcher.DrainRemaining()
			if len(unsent) > 0 && sp.ctx.Err() == nil {
				go func(targetCluster *serverCluster, frames []proto.Frame) {
					for _, f := range frames {
						if f.Type == proto.FrameHello {
							continue
						}
						if _, err := targetCluster.SendFrame("", f); err != nil {
							return
						}
					}
				}(cl, unsent)
			}
		}
		sp.logf("[SERVER] Звонок %s (client=%d, %s) завершён (%s)", slotID, call.PeerUserID, callKind, endReason)
	}()
}

func (sp *ServerPool) attachSlotToCluster(clusterID uint64, slot *serverCallSlot, prev *serverCluster) *serverCluster {
	if prev != nil && prev.id == clusterID {
		return prev
	}
	if prev != nil {
		prev.mu.Lock()
		delete(prev.pairs, slot.id)
		prev.mu.Unlock()
	}

	sp.mu.Lock()
	cl, ok := sp.clusters[clusterID]
	if !ok {
		maxPlain := sp.opts.Tuning.MaxChunkBytes - sp.box.Overhead() - proto.ReliableHeaderSize - proto.FrameHeaderSize - 16
		if maxPlain > 3072 {
			maxPlain = 3072
		}
		if maxPlain < 512 {
			maxPlain = 512
		}
		cctx, ccancel := context.WithCancel(sp.ctx)
		cl = &serverCluster{
			id:     clusterID,
			ctx:    cctx,
			cancel: ccancel,
			pairs:  make(map[string]*serverCallSlot),
			slotCh: make(chan struct{}),
		}
		cl.reliable = mux.NewReliableLink(cl.sendRawPacket)
		cl.reliable.SetOnExpire(func(seq uint32, retries int) {
			sp.logf("[SRV-ARQ] ⚠️ Серверный пакет cluster=%x seq=%d потерян после %d попыток!", clusterID, seq, retries)
		})
		cl.engine = mux.NewEngine(cctx, mux.Config{
			IsServer:          true,
			Carrier:           cl,
			StreamWindowBytes: sp.opts.Tuning.StreamWindowBytes,
			MaxDataPayload:    maxPlain,
			Logger:            sp.opts.Logger,
		})
		go cl.reliable.Run(cctx)
		sp.clusters[clusterID] = cl
	}
	sp.mu.Unlock()

	var replaced []*serverCallSlot
	cl.mu.Lock()
	// Evict any stale older slot belonging to the exact same client user_id so downlink never writes to a dead call!
	for oldID, oldSlot := range cl.pairs {
		if oldID != slot.id && oldSlot.peerUserID == slot.peerUserID {
			replaced = append(replaced, oldSlot)
			delete(cl.pairs, oldID)
		}
	}
	cl.pairs[slot.id] = slot
	cl.lastSeen.Store(time.Now().UnixNano())
	cl.notifySlotLocked()
	cl.mu.Unlock()

	for _, old := range replaced {
		old.cancel()
	}
	return cl
}

func (sp *ServerPool) gcIdleClustersLoop() {
	defer sp.wg.Done()
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-sp.ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-5 * time.Minute).UnixNano()
			var stale []*serverCluster
			sp.mu.Lock()
			for id, cl := range sp.clusters {
				cl.mu.RLock()
				empty := len(cl.pairs) == 0
				cl.mu.RUnlock()
				if empty && cl.lastSeen.Load() < cutoff {
					stale = append(stale, cl)
					delete(sp.clusters, id)
				}
			}
			sp.mu.Unlock()
			for _, cl := range stale {
				cl.cancel()
				_ = cl.engine.Close()
			}
		}
	}
}

func (sp *ServerPool) closeAllClusters() {
	sp.mu.Lock()
	list := make([]*serverCluster, 0, len(sp.clusters))
	for _, cl := range sp.clusters {
		list = append(list, cl)
	}
	sp.clusters = make(map[uint64]*serverCluster)
	sp.mu.Unlock()

	for _, cl := range list {
		cl.mu.Lock()
		for _, slot := range cl.pairs {
			slot.cancel()
			_ = slot.call.Discard(context.Background())
		}
		cl.pairs = make(map[string]*serverCallSlot)
		cl.mu.Unlock()
		cl.cancel()
		_ = cl.engine.Close()
	}
}

func (sp *ServerPool) logf(format string, args ...interface{}) {
	if sp.opts.Logger != nil {
		sp.opts.Logger.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
