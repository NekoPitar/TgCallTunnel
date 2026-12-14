package tgtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tdcrypto "github.com/gotd/td/crypto"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/telegram/downloader"
	"github.com/gotd/td/telegram/uploader"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"

	"tgcalltunnel/pkg/proto"
	"tgcalltunnel/pkg/tgsession"
)

const (
	// Matches VoIPService.java (CALL_MIN_LAYER = 65, Instance.getConnectionMaxLayer() = 92).
	CallMinLayer = 65
	CallMaxLayer = 92

	maxPendingSignalingPackets = 256
)

// DefaultLibraryVersions matches Telegram Android tgcalls registered versions so the server activates WebRTC audio & video signaling routing.
var DefaultLibraryVersions = []string{
	"2.4.4",
	"2.7.7",
	"4.0.0",
	"4.0.1",
	"4.1.2",
	"5.0.0",
	"7.0.0",
	"8.0.0",
	"9.0.0",
	"10.0.0",
	"11.0.0",
	"12.0.0",
	"13.0.0",
}

// DefaultCallProtocol returns the exact TL_phoneCallProtocol used in VoIPService.java.
func DefaultCallProtocol() tg.PhoneCallProtocol {
	vers := make([]string, len(DefaultLibraryVersions))
	copy(vers, DefaultLibraryVersions)
	return tg.PhoneCallProtocol{
		UDPP2P:          true,
		UDPReflector:    true,
		MinLayer:        CallMinLayer,
		MaxLayer:        CallMaxLayer,
		LibraryVersions: vers,
	}
}

// ErrorKind classifies Telegram RPC and call lifecycle errors for PoolManager state transitions.
type ErrorKind int

const (
	ErrTransient ErrorKind = iota
	ErrFloodWait
	ErrAccountDead
	ErrCallDropped
	ErrPrivacyRestricted
	ErrPeerFlood
	ErrChunkTooLarge
)

// ClassifyError inspects a gotd/Telegram RPC error and returns its ErrorKind and FLOOD_WAIT duration (if any).
func ClassifyError(err error) (ErrorKind, time.Duration) {
	if err == nil {
		return ErrTransient, 0
	}
	if d, ok := tgerr.AsFloodWait(err); ok {
		if d < time.Second {
			d = time.Second
		}
		return ErrFloodWait, d
	}

	var rpcErr *tgerr.Error
	if errors.As(err, &rpcErr) {
		t := strings.ToUpper(rpcErr.Type)
		switch {
		case strings.HasPrefix(t, "FLOOD_WAIT"), strings.HasPrefix(t, "FLOOD_PREMIUM_WAIT"):
			wait := time.Duration(rpcErr.Argument) * time.Second
			if wait <= 0 {
				wait = 30 * time.Second
			}
			return ErrFloodWait, wait

		case t == "PEER_FLOOD":
			return ErrPeerFlood, 2 * time.Minute

		case t == "USER_DEACTIVATED",
			t == "USER_DEACTIVATED_BAN",
			t == "AUTH_KEY_UNREGISTERED",
			t == "AUTH_KEY_INVALID",
			t == "AUTH_KEY_DUPLICATED",
			t == "PHONE_NUMBER_BANNED",
			t == "SESSION_REVOKED",
			t == "SESSION_EXPIRED",
			t == "USER_RESTRICTED":
			return ErrAccountDead, 0

		case t == "CALL_ALREADY_DECLINED",
			t == "CALL_PEER_INVALID",
			t == "CALL_ALREADY_ACCEPTED",
			t == "CALL_PROTOCOL_FLAGS_INVALID":
			return ErrCallDropped, 0

		case t == "DATA_INVALID",
			t == "DATA_TOO_LONG",
			t == "INPUT_REQUEST_TOO_LONG",
			t == "SIGNALING_DATA_INVALID":
			return ErrChunkTooLarge, 0

		case t == "USER_PRIVACY_RESTRICTED",
			t == "USER_IS_BLOCKED":
			return ErrPrivacyRestricted, 0
		}
	}

	up := strings.ToUpper(err.Error())
	if strings.Contains(up, "PEER_FLOOD") {
		return ErrPeerFlood, 2 * time.Minute
	}
	if strings.Contains(up, "INPUT_REQUEST_TOO_LONG") || strings.Contains(up, "DATA_TOO_LONG") {
		return ErrChunkTooLarge, 0
	}
	for _, deadToken := range []string{
		"USER_DEACTIVATED_BAN",
		"USER_DEACTIVATED",
		"AUTH_KEY_UNREGISTERED",
		"PHONE_NUMBER_BANNED",
		"SESSION_REVOKED",
	} {
		if strings.Contains(up, deadToken) {
			return ErrAccountDead, 0
		}
	}
	return ErrTransient, 0
}

// ConfigureCallPrivacy sets privacyKeyPhoneCall=Everybody and privacyKeyPhoneP2P=Nobody on the authenticated account.
func ConfigureCallPrivacy(ctx context.Context, api *tg.Client) error {
	_, err := api.AccountSetPrivacy(ctx, &tg.AccountSetPrivacyRequest{
		Key:   &tg.InputPrivacyKeyPhoneCall{},
		Rules: []tg.InputPrivacyRuleClass{&tg.InputPrivacyValueAllowAll{}},
	})
	if err != nil {
		return fmt.Errorf("set privacyKeyPhoneCall=Everybody: %w", err)
	}
	_, err = api.AccountSetPrivacy(ctx, &tg.AccountSetPrivacyRequest{
		Key:   &tg.InputPrivacyKeyPhoneP2P{},
		Rules: []tg.InputPrivacyRuleClass{&tg.InputPrivacyValueDisallowAll{}},
	})
	if err != nil {
		return fmt.Errorf("set privacyKeyPhoneP2P=Nobody: %w", err)
	}
	return nil
}

// ─── DH Key Exchange Helpers (matching VoIPService.java & Utilities.java) ───

type dhParams struct {
	version int
	pBytes  []byte
	p       *big.Int
	g       int
}

func fetchDHParams(ctx context.Context, api *tg.Client, cached *dhParams) (*dhParams, []byte, error) {
	ver := 0
	if cached != nil {
		ver = cached.version
	}
	res, err := api.MessagesGetDhConfig(ctx, &tg.MessagesGetDhConfigRequest{
		Version:      ver,
		RandomLength: 256,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("messages.getDhConfig: %w", err)
	}

	switch cfg := res.(type) {
	case *tg.MessagesDhConfig:
		pInt := new(big.Int).SetBytes(cfg.P)
		if errGP := tdcrypto.CheckGP(cfg.G, pInt); errGP != nil {
			return nil, nil, fmt.Errorf("invalid DH prime/generator from server: %w", errGP)
		}
		cpP := make([]byte, len(cfg.P))
		copy(cpP, cfg.P)
		return &dhParams{
			version: cfg.Version,
			pBytes:  cpP,
			p:       pInt,
			g:       cfg.G,
		}, cfg.Random, nil

	case *tg.MessagesDhConfigNotModified:
		if cached == nil {
			return nil, nil, errors.New("messages.dhConfigNotModified without cached DH params")
		}
		return cached, cfg.Random, nil

	default:
		return nil, nil, fmt.Errorf("unexpected messages.getDhConfig type %T", res)
	}
}

func isGoodGaAndGb(val, p *big.Int) bool {
	one := big.NewInt(1)
	pMinusOne := new(big.Int).Sub(p, one)
	return val.Cmp(one) > 0 && val.Cmp(pMinusOne) < 0
}

// generateDHKeyPair generates secret exponent (256B) and public g^exp mod p (exact 256B).
func generateDHKeyPair(params *dhParams, serverRandom []byte) (expBytes []byte, pubBytes []byte, err error) {
	gBig := big.NewInt(int64(params.g))
	for attempt := 0; attempt < 32; attempt++ {
		salt := make([]byte, 256)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		for i := 0; i < len(salt) && i < len(serverRandom); i++ {
			salt[i] ^= serverRandom[i]
		}
		exp := new(big.Int).SetBytes(salt)
		pub := new(big.Int).Exp(gBig, exp, params.p)
		if !isGoodGaAndGb(pub, params.p) {
			continue
		}
		rawPub := pub.Bytes()
		// Require MSB != 0 so big-endian representation is unambiguously 256 bytes everywhere (Java & Go).
		if len(rawPub) == 256 {
			return salt, rawPub, nil
		}
	}
	return nil, nil, errors.New("failed to generate valid 256-byte DH public value")
}

// deriveAuthKeyAndFingerprint computes authKey = (peerPub^exp) mod p (256 bytes)
// and Little-Endian 64-bit key_fingerprint = int64(LE(SHA1(authKey)[12:20])), per VoIPService.java & Utilities.bytesToLong.
func deriveAuthKeyAndFingerprint(params *dhParams, expBytes []byte, peerPubBytes []byte) ([]byte, int64, error) {
	peerPub := new(big.Int).SetBytes(peerPubBytes)
	if !isGoodGaAndGb(peerPub, params.p) {
		return nil, 0, errors.New("bad peer g_a/g_b value (outside (1, p-1))")
	}
	exp := new(big.Int).SetBytes(expBytes)
	shared := new(big.Int).Exp(peerPub, exp, params.p)
	if !isGoodGaAndGb(shared, params.p) {
		return nil, 0, errors.New("bad DH shared secret")
	}
	authKey := make([]byte, 256)
	shared.FillBytes(authKey)

	h := sha1.Sum(authKey)
	fp := int64(binary.LittleEndian.Uint64(h[12:20]))
	return authKey, fp, nil
}

// ─── Active Call Session ───

// CallSession represents one established 1-on-1 MTProto audio or video call transporting signaling packets.
type CallSession struct {
	CallID         int64
	AccessHash     int64
	PeerUserID     int64
	PeerAccessHash int64
	KeyFingerprint int64
	Video          bool
	StartedAt      time.Time

	client      *telegram.Client
	api         *tg.Client
	onSignaling func(data []byte)
	doneCh      chan struct{}
	closeOnce   sync.Once
	discardOnce sync.Once
	discarded   atomic.Bool
}

// Client returns the underlying *telegram.Client (used for multi-connection / cross-DC file transfers).
func (c *CallSession) Client() *telegram.Client {
	return c.client
}

// Peer returns the TL_inputPhoneCall for RPC requests.
func (c *CallSession) Peer() tg.InputPhoneCall {
	return tg.InputPhoneCall{
		ID:         c.CallID,
		AccessHash: c.AccessHash,
	}
}

// Done returns a channel closed when the call ends or is discarded by either side.
func (c *CallSession) Done() <-chan struct{} {
	return c.doneCh
}

// SendSignaling sends a binary payload via phone.sendSignalingData with a bounded per-RPC timeout.
func (c *CallSession) SendSignaling(ctx context.Context, data []byte) error {
	if c.discarded.Load() {
		return errors.New("tgtransport: call already discarded")
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	ok, err := c.api.PhoneSendSignalingData(sctx, &tg.PhoneSendSignalingDataRequest{
		Peer: c.Peer(),
		Data: data,
	})
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("phone.sendSignalingData returned false")
	}
	return nil
}

// Discard hangs up the call cleanly via phone.discardCall (NEVER calling saveCallDebug/saveCallLog/setCallRating).
func (c *CallSession) Discard(ctx context.Context) error {
	var discardErr error
	c.discardOnce.Do(func() {
		c.discarded.Store(true)
		c.markClosed()
		dur := int(time.Since(c.StartedAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		_, discardErr = c.api.PhoneDiscardCall(dctx, &tg.PhoneDiscardCallRequest{
			Video:        c.Video,
			Peer:         c.Peer(),
			Duration:     dur,
			Reason:       &tg.PhoneCallDiscardReasonHangup{},
			ConnectionID: 0,
		})
	})
	return discardErr
}

func (c *CallSession) markClosed() {
	c.closeOnce.Do(func() {
		close(c.doneCh)
	})
}

// UploadHybridBlock uploads an encrypted downlink chunk via dedicated Uploader pool + messages.sendMedia.
func (c *CallSession) UploadHybridBlock(ctx context.Context, cipherBlob []byte, nonce [12]byte) (proto.FileRefPayload, error) {
	var zero proto.FileRefPayload
	if c.PeerUserID == 0 {
		return zero, errors.New("hybrid upload: missing peer user_id")
	}
	var up *uploader.Uploader
	if c.client != nil {
		// Uses dedicated multi-connection upload pool so large chunks NEVER choke primary signaling RPCs!
		up = c.client.Uploader().WithPartSize(512 * 1024).WithThreads(4)
	} else {
		up = uploader.NewUploader(c.api).WithPartSize(512 * 1024).WithThreads(4)
	}
	inFile, err := up.FromBytes(ctx, "blk.dat", cipherBlob)
	if err != nil {
		return zero, fmt.Errorf("hybrid upload saveFilePart: %w", err)
	}

	var rndBuf [8]byte
	_, _ = rand.Read(rndBuf[:])
	rndID := int64(binary.LittleEndian.Uint64(rndBuf[:]))

	peer := &tg.InputPeerUser{
		UserID:     c.PeerUserID,
		AccessHash: c.PeerAccessHash,
	}
	mediaReq := &tg.MessagesSendMediaRequest{
		Silent:     true,
		Noforwards: true,
		Peer:       peer,
		RandomID:   rndID,
		Media: &tg.InputMediaUploadedDocument{
			File:     inFile,
			MimeType: "application/octet-stream",
			Attributes: []tg.DocumentAttributeClass{
				&tg.DocumentAttributeFilename{FileName: "blk.dat"},
			},
		},
	}

	updClass, err := c.api.MessagesSendMedia(ctx, mediaReq)
	if err != nil {
		return zero, fmt.Errorf("hybrid sendMedia: %w", err)
	}

	msgID, doc := extractDocumentFromUpdates(updClass)
	if doc == nil {
		return zero, errors.New("hybrid sendMedia: document metadata missing in updates")
	}

	// Schedule background auto-delete after 45s as a safety net even if client fails to delete after download.
	if msgID > 0 {
		api := c.api
		go func(id int) {
			time.Sleep(45 * time.Second)
			dctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			_, _ = api.MessagesDeleteMessages(dctx, &tg.MessagesDeleteMessagesRequest{
				Revoke: true,
				ID:     []int{id},
			})
		}(int(msgID))
	}

	return proto.FileRefPayload{
		MsgID:         msgID,
		DocID:         doc.ID,
		AccessHash:    doc.AccessHash,
		DCID:          int32(doc.DCID),
		Size:          int32(doc.Size),
		Nonce:         nonce,
		FileReference: doc.FileReference,
	}, nil
}

type memWriterAt struct {
	mu  sync.Mutex
	buf []byte
}

func (m *memWriterAt) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	end := int(off) + len(p)
	m.mu.Lock()
	if end > len(m.buf) {
		grown := make([]byte, end)
		copy(grown, m.buf)
		m.buf = grown
	}
	copy(m.buf[off:], p)
	m.mu.Unlock()
	return len(p), nil
}

// DownloadHybridBlock downloads an encrypted downlink chunk via multi-threaded cross-DC upload.getFile and deletes the message.
func DownloadHybridBlock(ctx context.Context, client *telegram.Client, api *tg.Client, ref proto.FileRefPayload) ([]byte, error) {
	loc := &tg.InputDocumentFileLocation{
		ID:            ref.DocID,
		AccessHash:    ref.AccessHash,
		FileReference: ref.FileReference,
	}

	var data []byte
	var dlErr error
	if client != nil {
		// Uses Client.FileDC pool: automatically follows FILE_MIGRATE_X (e.g. DC1 <-> DC2) and avoids primary signaling contention!
		if ref.Size > 0 {
			w := &memWriterAt{buf: make([]byte, ref.Size)}
			_, dlErr = client.Download(loc).WithThreads(4).Parallel(ctx, w)
			data = w.buf
		} else {
			var buf bytes.Buffer
			_, dlErr = client.Download(loc).Stream(ctx, &buf)
			data = buf.Bytes()
		}
	}
	if (client == nil || dlErr != nil) && api != nil && ctx.Err() == nil {
		dl := downloader.NewDownloader().WithPartSize(512 * 1024)
		if ref.Size > 0 {
			w := &memWriterAt{buf: make([]byte, ref.Size)}
			if _, err := dl.Download(api, loc).WithThreads(4).Parallel(ctx, w); err != nil {
				if dlErr != nil {
					return nil, fmt.Errorf("hybrid upload.getFile: %w (fallback: %v)", dlErr, err)
				}
				return nil, fmt.Errorf("hybrid upload.getFile parallel: %w", err)
			}
			data = w.buf
			dlErr = nil
		} else {
			var buf bytes.Buffer
			if _, err := dl.Download(api, loc).Stream(ctx, &buf); err != nil {
				if dlErr != nil {
					return nil, fmt.Errorf("hybrid upload.getFile: %w (fallback: %v)", dlErr, err)
				}
				return nil, fmt.Errorf("hybrid upload.getFile: %w", err)
			}
			data = buf.Bytes()
			dlErr = nil
		}
	}
	if dlErr != nil {
		return nil, fmt.Errorf("hybrid upload.getFile: %w", dlErr)
	}
	if ref.MsgID > 0 && api != nil {
		go func(id int) {
			dctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			_, _ = api.MessagesDeleteMessages(dctx, &tg.MessagesDeleteMessagesRequest{
				Revoke: true,
				ID:     []int{id},
			})
		}(int(ref.MsgID))
	}
	return data, nil
}

func extractDocumentFromUpdates(u tg.UpdatesClass) (int32, *tg.Document) {
	extractFromMsg := func(m tg.MessageClass) (int32, *tg.Document) {
		msg, ok := m.(*tg.Message)
		if !ok || msg.Media == nil {
			return 0, nil
		}
		docMedia, ok := msg.Media.(*tg.MessageMediaDocument)
		if !ok || docMedia.Document == nil {
			return 0, nil
		}
		doc, ok := docMedia.Document.(*tg.Document)
		if !ok {
			return 0, nil
		}
		return int32(msg.ID), doc
	}

	switch v := u.(type) {
	case *tg.Updates:
		for _, item := range v.Updates {
			if nm, ok := item.(*tg.UpdateNewMessage); ok {
				if id, doc := extractFromMsg(nm.Message); doc != nil {
					return id, doc
				}
			}
		}
	case *tg.UpdatesCombined:
		for _, item := range v.Updates {
			if nm, ok := item.(*tg.UpdateNewMessage); ok {
				if id, doc := extractFromMsg(nm.Message); doc != nil {
					return id, doc
				}
			}
		}
	}
	return 0, nil
}

// ─── MTProto Account Node (runs gotd client + handles outgoing/incoming 1-on-1 calls) ───

// NodeOptions configures an AccountNode wrapping a single Telegram session.
type NodeOptions struct {
	Account          tgsession.AccountSession
	PersistSession   bool
	FallbackAPIID    int
	FallbackAPIHash  string
	Resolver         dcs.Resolver
	AllowedClientIDs map[int64]bool
	OnIncomingCall   func(call *CallSession, setHandler func(onData func([]byte)))
	OnTransportDrop  func(err error)
	Logger           *log.Logger
}

type pendingIncomingCall struct {
	callID     int64
	accessHash int64
	adminID    int64
	video      bool
	gaHash     []byte
	expB       []byte
	dh         *dhParams
	earlyData  [][]byte
}

type pendingOutgoingCall struct {
	callID     int64
	acceptedCh chan *tg.PhoneCallAccepted
	discardCh  chan string
	earlyData  [][]byte
}

// AccountNode maintains a live MTProto connection for one Telegram account and manages 1-on-1 call handshakes.
type AccountNode struct {
	opts    NodeOptions
	storage *tgsession.Storage
	disp    tg.UpdateDispatcher
	client  *telegram.Client
	api     *tg.Client

	readyCh         chan struct{}
	isReady         atomic.Bool
	reconnectWakeCh chan struct{}

	mu             sync.Mutex
	dhCache        *dhParams
	peerHashes     map[int64]int64  // userID -> accessHash
	fileRefs       map[int64][]byte // docID -> client-owned FileReference (for HybridFileDownlink)
	contactsSynced map[int64]bool   // userID -> already ensured in contacts
	active         map[int64]*CallSession
	incoming       map[int64]*pendingIncomingCall
	outgoing       map[int64]*pendingOutgoingCall
}

// NewAccountNode creates an AccountNode for a single Telegram session.
func NewAccountNode(opts NodeOptions) (*AccountNode, error) {
	apiID := opts.Account.APIID
	if apiID == 0 {
		apiID = opts.FallbackAPIID
	}
	apiHash := opts.Account.APIHash
	if apiHash == "" {
		apiHash = opts.FallbackAPIHash
	}
	if apiID == 0 || apiHash == "" {
		apiID = telegram.TestAppID
		apiHash = telegram.TestAppHash
	}

	accCopy := opts.Account
	storage := tgsession.NewStorage(&accCopy, opts.PersistSession)
	disp := tg.NewUpdateDispatcher()

	devModel := accCopy.DeviceModel
	if devModel == "" {
		devModel = "Android Device"
	}
	sysVer := accCopy.SystemVersion
	if sysVer == "" {
		sysVer = "SDK 34"
	}
	appVer := accCopy.AppVersion
	if appVer == "" {
		appVer = "11.5.0"
	}

	n := &AccountNode{
		opts:            opts,
		storage:         storage,
		disp:            disp,
		readyCh:         make(chan struct{}),
		reconnectWakeCh: make(chan struct{}, 1),
		peerHashes:      make(map[int64]int64),
		fileRefs:        make(map[int64][]byte),
		contactsSynced:  make(map[int64]bool),
		active:          make(map[int64]*CallSession),
		incoming:        make(map[int64]*pendingIncomingCall),
		outgoing:        make(map[int64]*pendingOutgoingCall),
	}

	disp.OnPhoneCall(n.handleUpdatePhoneCall)
	disp.OnPhoneCallSignalingData(n.handleUpdateSignalingData)
	disp.OnNewMessage(n.handleUpdateNewMessage)

	n.client = telegram.NewClient(apiID, apiHash, telegram.Options{
		SessionStorage:    storage,
		Resolver:          opts.Resolver,
		UpdateHandler:     disp,
		DialTimeout:       20 * time.Second,
		MigrationTimeout:  25 * time.Second,
		RetryInterval:     2 * time.Second,
		MaxRetries:        3,
		CompressThreshold: -1, // Payloads are already ChaCha20-Poly1305 encrypted; skip wasteful GZIP!
		AckInterval:       100 * time.Millisecond,
		AckBatchSize:      32,
		PingInterval:      20 * time.Second,
		PingTimeout:       20 * time.Second,
		FilePoolSize:      4,
		FileConnRequests:  6,
		UploadPoolSize:    4,
		OnConnDead: func(ev telegram.ConnDeadEvent) {
			go func() {
				n.logf("[MTPROTO] 🔌 Обрыв сокета DC%d (%v): %v", ev.DC, ev.Kind, ev.Err)
				if opts.OnTransportDrop != nil {
					opts.OnTransportDrop(ev.Err)
				}
			}()
		},
		OnConnectionState: func(state telegram.ConnectionState) {
			if !n.isReady.Load() {
				return
			}
			go n.logf("[MTPROTO] 🔄 Состояние MTProto: %s", state.String())
			if state == telegram.ConnectionStateReady {
				// Immediately re-prime UpdatesGetState after any underlying MTProxy/TCP reconnect
				// so Telegram DC resumes pushing updatePhoneCallSignalingData with zero stall!
				select {
				case n.reconnectWakeCh <- struct{}{}:
				default:
				}
			}
		},
		Device: telegram.DeviceConfig{
			DeviceModel:    devModel,
			SystemVersion:  sysVer,
			AppVersion:     appVer,
			SystemLangCode: "en",
			LangCode:       "en",
		},
	})
	n.api = n.client.API()
	return n, nil
}

// API returns the underlying *tg.Client once Ready() is closed.
func (n *AccountNode) API() *tg.Client {
	return n.api
}

// Client returns the underlying *telegram.Client (for multi-connection cross-DC downloads).
func (n *AccountNode) Client() *telegram.Client {
	return n.client
}

// LookupFileReference returns a client-received FileReference cached from UpdateNewMessage for docID, if seen.
func (n *AccountNode) LookupFileReference(docID int64) []byte {
	n.mu.Lock()
	ref := n.fileRefs[docID]
	n.mu.Unlock()
	if len(ref) == 0 {
		return nil
	}
	cp := make([]byte, len(ref))
	copy(cp, ref)
	return cp
}

func (n *AccountNode) handleUpdateNewMessage(_ context.Context, _ tg.Entities, u *tg.UpdateNewMessage) error {
	msg, ok := u.Message.(*tg.Message)
	if !ok || msg.Media == nil {
		return nil
	}
	docMedia, ok := msg.Media.(*tg.MessageMediaDocument)
	if !ok || docMedia.Document == nil {
		return nil
	}
	doc, ok := docMedia.Document.(*tg.Document)
	if !ok || doc.ID == 0 || len(doc.FileReference) == 0 {
		return nil
	}
	cp := make([]byte, len(doc.FileReference))
	copy(cp, doc.FileReference)
	n.mu.Lock()
	if len(n.fileRefs) >= 64 {
		// Evict arbitrary old entries to bound memory
		for k := range n.fileRefs {
			delete(n.fileRefs, k)
			if len(n.fileRefs) < 48 {
				break
			}
		}
	}
	n.fileRefs[doc.ID] = cp
	n.mu.Unlock()
	return nil
}

// Account returns the latest account metadata (including self UserID and DCID).
func (n *AccountNode) Account() tgsession.AccountSession {
	return n.storage.Account()
}

// Ready returns a channel closed once the MTProto connection is authenticated and receiving updates.
func (n *AccountNode) Ready() <-chan struct{} {
	return n.readyCh
}

// Run connects to Telegram (via MTProxy if configured), verifies authorization, and pumps updates until ctx ends.
func (n *AccountNode) Run(ctx context.Context) error {
	return n.client.Run(ctx, func(ctx context.Context) error {
		self, err := n.client.Self(ctx)
		if err != nil {
			return fmt.Errorf("verify self auth: %w", err)
		}
		_ = n.storage.UpdateMeta(func(acc *tgsession.AccountSession) {
			acc.UserID = self.ID
			acc.AccessHash = self.AccessHash
			if self.Username != "" {
				acc.Username = self.Username
			}
			if self.Phone != "" {
				acc.Phone = self.Phone
			}
		})

		// Ensure call privacy allows calls (best-effort; prevents USER_PRIVACY_RESTRICTED after privacy resets)
		pctx, pcancel := context.WithTimeout(ctx, 8*time.Second)
		_ = ConfigureCallPrivacy(pctx, n.api)
		pcancel()

		// Prime state via UpdatesGetState so Telegram pushes realtime updatePhoneCall & updatePhoneCallSignalingData!
		_, _ = n.api.UpdatesGetState(ctx)

		n.isReady.Store(true)
		close(n.readyCh)

		// Periodic UpdatesGetState keepalive every 40s + immediate re-prime on any MTProto reconnect.
		ticker := time.NewTicker(40 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				n.discardAllActive()
				return ctx.Err()
			case <-n.reconnectWakeCh:
				pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, _ = n.api.UpdatesGetState(pctx)
				cancel()
			case <-ticker.C:
				pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_, _ = n.api.UpdatesGetState(pctx)
				cancel()
			}
		}
	})
}

func (n *AccountNode) discardAllActive() {
	n.mu.Lock()
	calls := make([]*CallSession, 0, len(n.active))
	for _, c := range n.active {
		calls = append(calls, c)
	}
	n.active = make(map[int64]*CallSession)
	n.mu.Unlock()

	for _, c := range calls {
		_ = c.Discard(context.Background())
	}
}

// ResolveServerUser obtains a valid tg.InputUser (with per-account access_hash) for a ServerPeer.
func (n *AccountNode) ResolveServerUser(ctx context.Context, peer tgsession.ServerPeer) (*tg.InputUser, error) {
	n.mu.Lock()
	if ah, ok := n.peerHashes[peer.UserID]; ok && ah != 0 {
		n.mu.Unlock()
		return &tg.InputUser{UserID: peer.UserID, AccessHash: ah}, nil
	}
	n.mu.Unlock()

	var lastResolveErr error

	uname := strings.TrimPrefix(strings.TrimSpace(peer.Username), "@")
	if uname != "" {
		res, err := n.api.ContactsResolveUsername(ctx, &tg.ContactsResolveUsernameRequest{
			Username: uname,
		})
		if err != nil {
			kind, _ := ClassifyError(err)
			if kind == ErrFloodWait || kind == ErrAccountDead {
				return nil, fmt.Errorf("resolve server username @%s: %w", uname, err)
			}
			lastResolveErr = fmt.Errorf("resolve @%s: %w", uname, err)
			n.logf("[CALL] ⚠️ Не удалось найти @%s (%v), пробуем резервный поиск по контактам/телефону/диалогам...", uname, err)
		} else {
			for _, uClass := range res.Users {
				if u, ok := uClass.(*tg.User); ok && (peer.UserID == 0 || u.ID == peer.UserID) {
					n.mu.Lock()
					n.peerHashes[u.ID] = u.AccessHash
					n.mu.Unlock()
					return &tg.InputUser{UserID: u.ID, AccessHash: u.AccessHash}, nil
				}
			}
		}
	}

	if peer.Phone != "" {
		phoneNorm := "+" + strings.TrimPrefix(strings.TrimSpace(peer.Phone), "+")
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		imp, err := n.api.ContactsImportContacts(ctx, []tg.InputPhoneContact{
			{
				ClientID:  int64(binary.LittleEndian.Uint64(rnd[:])),
				Phone:     phoneNorm,
				FirstName: "TG",
				LastName:  "Peer",
			},
		})
		if err == nil {
			for _, uClass := range imp.Users {
				if u, ok := uClass.(*tg.User); ok && (peer.UserID == 0 || u.ID == peer.UserID) {
					n.mu.Lock()
					n.peerHashes[u.ID] = u.AccessHash
					n.mu.Unlock()
					return &tg.InputUser{UserID: u.ID, AccessHash: u.AccessHash}, nil
				}
			}
		}
	}

	// Check existing contacts list by user_id
	if peer.UserID != 0 {
		if contactsRes, err := n.api.ContactsGetContacts(ctx, 0); err == nil {
			if cList, ok := contactsRes.(*tg.ContactsContacts); ok {
				for _, uClass := range cList.Users {
					if u, ok := uClass.(*tg.User); ok && u.ID == peer.UserID && u.AccessHash != 0 {
						n.mu.Lock()
						n.peerHashes[u.ID] = u.AccessHash
						n.mu.Unlock()
						return &tg.InputUser{UserID: u.ID, AccessHash: u.AccessHash}, nil
					}
				}
			}
		}
	}

	// Last resort: scan recent dialogs if the two accounts previously interacted
	if peer.UserID != 0 {
		dlgs, err := n.api.MessagesGetDialogs(ctx, &tg.MessagesGetDialogsRequest{
			OffsetPeer: &tg.InputPeerEmpty{},
			Limit:      50,
		})
		if err == nil {
			var users []tg.UserClass
			switch d := dlgs.(type) {
			case *tg.MessagesDialogs:
				users = d.Users
			case *tg.MessagesDialogsSlice:
				users = d.Users
			}
			for _, uClass := range users {
				if u, ok := uClass.(*tg.User); ok && u.ID == peer.UserID && u.AccessHash != 0 {
					n.mu.Lock()
					n.peerHashes[u.ID] = u.AccessHash
					n.mu.Unlock()
					return &tg.InputUser{UserID: u.ID, AccessHash: u.AccessHash}, nil
				}
			}
		}
	}

	if lastResolveErr != nil {
		return nil, fmt.Errorf("cannot resolve access_hash for server user_id=%d (%v)", peer.UserID, lastResolveErr)
	}
	return nil, fmt.Errorf("cannot resolve access_hash for server user_id=%d (configure @username on server account!)", peer.UserID)
}

func (n *AccountNode) ensureContactOnce(ctx context.Context, inputUser *tg.InputUser, firstName, lastName, phone string) {
	if inputUser == nil || inputUser.UserID == 0 || inputUser.AccessHash == 0 {
		return
	}
	n.mu.Lock()
	if n.contactsSynced[inputUser.UserID] {
		n.mu.Unlock()
		return
	}
	n.contactsSynced[inputUser.UserID] = true
	n.mu.Unlock()

	if strings.TrimSpace(firstName) == "" {
		firstName = fmt.Sprintf("Peer%d", inputUser.UserID%100000)
	}
	phoneNorm := ""
	if p := strings.TrimSpace(phone); p != "" {
		phoneNorm = "+" + strings.TrimPrefix(p, "+")
	}

	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, err := n.api.ContactsAddContact(cctx, &tg.ContactsAddContactRequest{
		AddPhonePrivacyException: true,
		ID:                       inputUser,
		FirstName:                firstName,
		LastName:                 lastName,
		Phone:                    phoneNorm,
	})
	if err == nil {
		n.logf("[CONTACTS] ✅ Добавлен в контакты user_id=%d (%s)", inputUser.UserID, firstName)
	}
}

// DialCall executes the full honest caller DH VoIP handshake (getDhConfig -> requestCall -> wait accepted -> confirmCall).
// When video is true, initiates a Telegram Video Call (TL_phone.requestCall video=true).
func (n *AccountNode) DialCall(ctx context.Context, peer tgsession.ServerPeer, video bool, onSignaling func([]byte)) (*CallSession, error) {
	inputUser, err := n.ResolveServerUser(ctx, peer)
	if err != nil {
		return nil, err
	}

	// Proactively add server peer to client contacts once so mutual contacts prevent PEER_FLOOD / privacy blocks
	n.ensureContactOnce(ctx, inputUser, peerFirstName(peer), "TG", peer.Phone)

	n.mu.Lock()
	cachedDH := n.dhCache
	n.mu.Unlock()

	dh, srvRand, err := fetchDHParams(ctx, n.api, cachedDH)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.dhCache = dh
	n.mu.Unlock()

	expA, ga, err := generateDHKeyPair(dh, srvRand)
	if err != nil {
		return nil, err
	}
	gaHash := sha256.Sum256(ga)

	var rndBuf [4]byte
	if _, err := rand.Read(rndBuf[:]); err != nil {
		return nil, err
	}
	randomID := int(int32(binary.LittleEndian.Uint32(rndBuf[:])))
	if randomID == 0 {
		randomID = 1
	}

	reqRes, err := n.api.PhoneRequestCall(ctx, &tg.PhoneRequestCallRequest{
		Video:    video,
		UserID:   inputUser,
		RandomID: randomID,
		GAHash:   gaHash[:],
		Protocol: DefaultCallProtocol(),
	})
	if err != nil {
		if kind, _ := ClassifyError(err); kind == ErrPrivacyRestricted {
			// Best-effort: add server peer to contacts and retry once
			_, _ = n.api.ContactsAddContact(ctx, &tg.ContactsAddContactRequest{
				ID:        inputUser,
				FirstName: "TG",
				LastName:  "Server",
				Phone:     peer.Phone,
			})
			reqRes, err = n.api.PhoneRequestCall(ctx, &tg.PhoneRequestCallRequest{
				Video:    video,
				UserID:   inputUser,
				RandomID: randomID + 1,
				GAHash:   gaHash[:],
				Protocol: DefaultCallProtocol(),
			})
		}
		if err != nil {
			return nil, fmt.Errorf("phone.requestCall: %w", err)
		}
	}

	callID, accessHash, earlyAccepted, err := extractRequestedCallInfo(reqRes.PhoneCall)
	if err != nil {
		return nil, err
	}

	waiter := &pendingOutgoingCall{
		callID:     callID,
		acceptedCh: make(chan *tg.PhoneCallAccepted, 1),
		discardCh:  make(chan string, 1),
	}
	if earlyAccepted != nil {
		waiter.acceptedCh <- earlyAccepted
	}

	n.mu.Lock()
	// Check if updatePhoneCall(Accepted) arrived right before PhoneRequestCall RPC returned!
	if prev, ok := n.outgoing[callID]; ok {
		waiter = prev
	} else {
		n.outgoing[callID] = waiter
	}
	n.mu.Unlock()

	defer func() {
		n.mu.Lock()
		delete(n.outgoing, callID)
		n.mu.Unlock()
	}()

	var accepted *tg.PhoneCallAccepted
	select {
	case <-ctx.Done():
		_, _ = n.api.PhoneDiscardCall(context.Background(), &tg.PhoneDiscardCallRequest{
			Video:  video,
			Peer:   tg.InputPhoneCall{ID: callID, AccessHash: accessHash},
			Reason: &tg.PhoneCallDiscardReasonMissed{},
		})
		return nil, ctx.Err()
	case reason := <-waiter.discardCh:
		return nil, fmt.Errorf("call %d discarded during ringing: %s", callID, reason)
	case accepted = <-waiter.acceptedCh:
	}

	if accepted.AccessHash != 0 {
		accessHash = accepted.AccessHash
	}

	_, fingerprint, err := deriveAuthKeyAndFingerprint(dh, expA, accepted.GB)
	if err != nil {
		_, _ = n.api.PhoneDiscardCall(context.Background(), &tg.PhoneDiscardCallRequest{
			Video:  video,
			Peer:   tg.InputPhoneCall{ID: callID, AccessHash: accessHash},
			Reason: &tg.PhoneCallDiscardReasonDisconnect{},
		})
		return nil, fmt.Errorf("caller DH derive: %w", err)
	}

	sess := &CallSession{
		CallID:         callID,
		AccessHash:     accessHash,
		PeerUserID:     inputUser.UserID,
		PeerAccessHash: inputUser.AccessHash,
		KeyFingerprint: fingerprint,
		Video:          video,
		StartedAt:      time.Now(),
		client:         n.client,
		api:            n.api,
		onSignaling:    onSignaling,
		doneCh:         make(chan struct{}),
	}

	// Register in n.active BEFORE PhoneConfirmCall so zero immediate signaling packets from server are missed!
	n.mu.Lock()
	early := waiter.earlyData
	waiter.earlyData = nil
	n.active[callID] = sess
	n.mu.Unlock()

	_, err = n.api.PhoneConfirmCall(ctx, &tg.PhoneConfirmCallRequest{
		Peer:           sess.Peer(),
		GA:             ga,
		KeyFingerprint: fingerprint,
		Protocol:       DefaultCallProtocol(),
	})
	if err != nil {
		n.mu.Lock()
		delete(n.active, callID)
		n.mu.Unlock()
		_ = sess.Discard(context.Background())
		return nil, fmt.Errorf("phone.confirmCall: %w", err)
	}

	if onSignaling != nil {
		for _, pkt := range early {
			onSignaling(pkt)
		}
	}
	return sess, nil
}

func extractRequestedCallInfo(pc tg.PhoneCallClass) (int64, int64, *tg.PhoneCallAccepted, error) {
	switch c := pc.(type) {
	case *tg.PhoneCallWaiting:
		return c.ID, c.AccessHash, nil, nil
	case *tg.PhoneCallAccepted:
		return c.ID, c.AccessHash, c, nil
	case *tg.PhoneCall:
		return c.ID, c.AccessHash, nil, nil
	case *tg.PhoneCallDiscarded:
		return 0, 0, nil, fmt.Errorf("call %d immediately discarded", c.ID)
	default:
		return 0, 0, nil, fmt.Errorf("unexpected phone.requestCall response %T", pc)
	}
}

func (n *AccountNode) handleUpdatePhoneCall(ctx context.Context, e tg.Entities, u *tg.UpdatePhoneCall) error {
	// Cache user access hashes from update entities so server can send hybrid_file_downlink media back to caller!
	if len(e.Users) > 0 {
		n.mu.Lock()
		for id, usr := range e.Users {
			if usr != nil && usr.AccessHash != 0 {
				n.peerHashes[id] = usr.AccessHash
			}
		}
		n.mu.Unlock()
	}

	switch call := u.PhoneCall.(type) {
	case *tg.PhoneCallRequested:
		if n.opts.OnIncomingCall == nil {
			return nil
		}
		if len(n.opts.AllowedClientIDs) > 0 && !n.opts.AllowedClientIDs[call.AdminID] {
			n.logf("[CALL] Ignoring incoming call %d from unauthorized user_id=%d", call.ID, call.AdminID)
			_, _ = n.api.PhoneDiscardCall(ctx, &tg.PhoneDiscardCallRequest{
				Video:  call.Video,
				Peer:   tg.InputPhoneCall{ID: call.ID, AccessHash: call.AccessHash},
				Reason: &tg.PhoneCallDiscardReasonBusy{},
			})
			return nil
		}
		// Proactively add authorized caller to server contacts in background for mutual-contact trust!
		if callerUser, ok := e.Users[call.AdminID]; ok && callerUser != nil && callerUser.AccessHash != 0 && !callerUser.Contact {
			inCaller := &tg.InputUser{UserID: callerUser.ID, AccessHash: callerUser.AccessHash}
			fn := callerUser.FirstName
			ln := callerUser.LastName
			ph := callerUser.Phone
			go n.ensureContactOnce(context.Background(), inCaller, fn, ln, ph)
		}
		go n.acceptIncomingCall(call)

	case *tg.PhoneCallAccepted:
		n.mu.Lock()
		waiter, ok := n.outgoing[call.ID]
		if !ok {
			waiter = &pendingOutgoingCall{
				callID:     call.ID,
				acceptedCh: make(chan *tg.PhoneCallAccepted, 1),
				discardCh:  make(chan string, 1),
			}
			n.outgoing[call.ID] = waiter
		}
		n.mu.Unlock()
		select {
		case waiter.acceptedCh <- call:
		default:
		}

	case *tg.PhoneCall:
		// Server-side completion after client invokes phone.confirmCall!
		n.mu.Lock()
		inc, ok := n.incoming[call.ID]
		if ok {
			delete(n.incoming, call.ID)
		}
		peerAH := n.peerHashes[call.AdminID]
		n.mu.Unlock()
		if !ok {
			return nil
		}

		isVideo := call.Video || inc.video

		// Verify SHA256(g_a) == g_a_hash (VoIPService.java line 2085)
		gotHash := sha256.Sum256(call.GAOrB)
		if len(inc.gaHash) != 32 || subtle.ConstantTimeCompare(gotHash[:], inc.gaHash) != 1 {
			n.logf("[CALL] Rejecting call %d: g_a_hash mismatch!", call.ID)
			_, _ = n.api.PhoneDiscardCall(ctx, &tg.PhoneDiscardCallRequest{
				Video:  isVideo,
				Peer:   tg.InputPhoneCall{ID: call.ID, AccessHash: call.AccessHash},
				Reason: &tg.PhoneCallDiscardReasonDisconnect{},
			})
			return nil
		}

		// Verify key_fingerprint (VoIPService.java line 2124)
		_, fp, err := deriveAuthKeyAndFingerprint(inc.dh, inc.expB, call.GAOrB)
		if err != nil || fp != call.KeyFingerprint {
			n.logf("[CALL] Rejecting call %d: key_fingerprint mismatch (got=%d want=%d err=%v)", call.ID, call.KeyFingerprint, fp, err)
			_, _ = n.api.PhoneDiscardCall(ctx, &tg.PhoneDiscardCallRequest{
				Video:  isVideo,
				Peer:   tg.InputPhoneCall{ID: call.ID, AccessHash: call.AccessHash},
				Reason: &tg.PhoneCallDiscardReasonDisconnect{},
			})
			return nil
		}

		sess := &CallSession{
			CallID:         call.ID,
			AccessHash:     call.AccessHash,
			PeerUserID:     call.AdminID,
			PeerAccessHash: peerAH,
			KeyFingerprint: fp,
			Video:          isVideo,
			StartedAt:      time.Now(),
			client:         n.client,
			api:            n.api,
			doneCh:         make(chan struct{}),
		}

		if n.opts.OnIncomingCall != nil {
			n.opts.OnIncomingCall(sess, func(onData func([]byte)) {
				sess.onSignaling = onData
			})
		}

		// Evict any superseded zombie call from the exact same client user_id on this server account
		var staleCalls []*CallSession
		n.mu.Lock()
		for oldID, oldSess := range n.active {
			if oldID != call.ID && oldSess.PeerUserID == call.AdminID {
				staleCalls = append(staleCalls, oldSess)
				delete(n.active, oldID)
			}
		}
		n.active[call.ID] = sess
		early := inc.earlyData
		inc.earlyData = nil
		n.mu.Unlock()

		for _, old := range staleCalls {
			old.discarded.Store(true)
			old.markClosed()
		}

		if sess.onSignaling != nil {
			for _, pkt := range early {
				sess.onSignaling(pkt)
			}
		}

	case *tg.PhoneCallDiscarded:
		n.mu.Lock()
		if waiter, ok := n.outgoing[call.ID]; ok {
			reason := fmt.Sprintf("%T", call.Reason)
			select {
			case waiter.discardCh <- reason:
			default:
			}
		}
		delete(n.incoming, call.ID)
		sess, wasActive := n.active[call.ID]
		if wasActive {
			delete(n.active, call.ID)
		}
		n.mu.Unlock()

		if wasActive && sess != nil {
			sess.discarded.Store(true)
			sess.markClosed()
		}
	}
	return nil
}

func (n *AccountNode) acceptIncomingCall(req *tg.PhoneCallRequested) {
	actx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	inPeer := tg.InputPhoneCall{ID: req.ID, AccessHash: req.AccessHash}

	// Step 1: phone.receivedCall (VoIPService.java line 1262)
	_, err := n.api.PhoneReceivedCall(actx, inPeer)
	if err != nil {
		n.logf("[CALL] phone.receivedCall(%d) error: %v", req.ID, err)
	}

	// Step 2: messages.getDhConfig & generate g_b (VoIPService.java line 4611)
	n.mu.Lock()
	cachedDH := n.dhCache
	n.mu.Unlock()

	dh, srvRand, err := fetchDHParams(actx, n.api, cachedDH)
	if err != nil {
		n.logf("[CALL] getDhConfig(%d) failed: %v", req.ID, err)
		return
	}
	n.mu.Lock()
	n.dhCache = dh
	n.mu.Unlock()

	expB, gb, err := generateDHKeyPair(dh, srvRand)
	if err != nil {
		n.logf("[CALL] generate g_b(%d) failed: %v", req.ID, err)
		return
	}

	gaHashCopy := make([]byte, len(req.GAHash))
	copy(gaHashCopy, req.GAHash)
	inc := &pendingIncomingCall{
		callID:     req.ID,
		accessHash: req.AccessHash,
		adminID:    req.AdminID,
		video:      req.Video,
		gaHash:     gaHashCopy,
		expB:       expB,
		dh:         dh,
	}

	n.mu.Lock()
	n.incoming[req.ID] = inc
	n.mu.Unlock()

	// Step 3: phone.acceptCall (VoIPService.java line 4655)
	_, err = n.api.PhoneAcceptCall(actx, &tg.PhoneAcceptCallRequest{
		Peer:     inPeer,
		GB:       gb,
		Protocol: DefaultCallProtocol(),
	})
	if err != nil {
		n.mu.Lock()
		delete(n.incoming, req.ID)
		n.mu.Unlock()
		n.logf("[CALL] phone.acceptCall(%d) failed: %v", req.ID, err)
		return
	}
	callKind := "аудиозвонок"
	if req.Video {
		callKind = "видеозвонок"
	}
	n.logf("[CALL] Принят входящий %s id=%d от user_id=%d, ожидание confirmCall", callKind, req.ID, req.AdminID)
}

func (n *AccountNode) handleUpdateSignalingData(_ context.Context, _ tg.Entities, u *tg.UpdatePhoneCallSignalingData) error {
	if len(u.Data) == 0 {
		return nil
	}
	cp := make([]byte, len(u.Data))
	copy(cp, u.Data)

	n.mu.Lock()
	sess := n.active[u.PhoneCallID]
	if sess == nil {
		// Buffer early signaling packets arriving before confirmCall update completes (VoIPService.java line 1666)
		if inc, ok := n.incoming[u.PhoneCallID]; ok && len(inc.earlyData) < maxPendingSignalingPackets {
			inc.earlyData = append(inc.earlyData, cp)
		} else if out, ok := n.outgoing[u.PhoneCallID]; ok && len(out.earlyData) < maxPendingSignalingPackets {
			out.earlyData = append(out.earlyData, cp)
		}
		n.mu.Unlock()
		return nil
	}
	cb := sess.onSignaling
	n.mu.Unlock()

	if cb != nil {
		cb(cp)
	}
	return nil
}

func (n *AccountNode) logf(format string, args ...interface{}) {
	if n.opts.Logger != nil {
		n.opts.Logger.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
