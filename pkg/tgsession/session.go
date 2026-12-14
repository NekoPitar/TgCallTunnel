package tgsession

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/gotd/td/session"
)

// Default Telegram production DC IPv4 endpoints.
var defaultDCAddrs = map[int]string{
	1: "149.154.175.53:443",
	2: "149.154.167.51:443",
	3: "149.154.175.100:443",
	4: "149.154.167.91:443",
	5: "91.108.56.130:443",
}

// DefaultDCAddr returns the canonical IPv4:port for a Telegram DC (1..5).
func DefaultDCAddr(dc int) string {
	if addr, ok := defaultDCAddrs[dc]; ok {
		return addr
	}
	return defaultDCAddrs[2]
}

// AccountSession holds both gotd MTProto auth key state and account metadata for DC-aware pairing.
type AccountSession struct {
	Name          string          `json:"name,omitempty"`
	Role          string          `json:"role,omitempty"` // "client" or "server"
	UserID        int64           `json:"user_id,omitempty"`
	AccessHash    int64           `json:"access_hash,omitempty"`
	Username      string          `json:"username,omitempty"`
	Phone         string          `json:"phone,omitempty"`
	DCID          int             `json:"dc_id,omitempty"`
	APIID         int             `json:"api_id,omitempty"`
	APIHash       string          `json:"api_hash,omitempty"`
	DeviceModel   string          `json:"device_model,omitempty"`
	SystemVersion string          `json:"system_version,omitempty"`
	AppVersion    string          `json:"app_version,omitempty"`
	GotdSession   json.RawMessage `json:"gotd_session"`

	filePath string
}

// ServerPeer describes a server-side Telegram account that clients can dial.
type ServerPeer struct {
	Name     string `json:"name,omitempty"`
	UserID   int64  `json:"user_id"`
	Username string `json:"username,omitempty"`
	Phone    string `json:"phone,omitempty"`
	DCID     int    `json:"dc_id,omitempty"`
}

// PoolTuning holds runtime-configurable batching, rate-limit, call mode, pipelining, and hybrid file downlink settings.
type PoolTuning struct {
	ActivePairs          int     `json:"active_pairs"`
	CallMode             string  `json:"call_mode,omitempty"` // "audio" or "video"
	BatchIntervalMs      int     `json:"batch_interval_ms"`
	MaxChunkBytes        int     `json:"max_chunk_bytes"`
	MaxPPS               float64 `json:"max_pps"`
	MaxInflight          int     `json:"max_inflight,omitempty"`
	StreamWindowBytes    int     `json:"stream_window_bytes"`
	HybridFileDownlink   bool    `json:"hybrid_file_downlink"`
	HybridThresholdBytes int     `json:"hybrid_threshold_bytes"`
	CallMaxLifetimeSec   int     `json:"call_max_lifetime_sec"`
}

// IsVideoCall returns true when CallMode is configured to "video".
func (t PoolTuning) IsVideoCall() bool {
	return strings.EqualFold(strings.TrimSpace(t.CallMode), "video")
}

// DefaultTuning returns stable high-throughput, AIMD-protected defaults suitable for Telegram VoIP signaling
// without triggering MTProto transport -429 flood disconnects over Fake-TLS proxies.
func DefaultTuning() PoolTuning {
	return PoolTuning{
		ActivePairs:          2,
		CallMode:             "audio",
		BatchIntervalMs:      12,
		MaxChunkBytes:        12288,
		MaxPPS:               16.0,
		MaxInflight:          4,
		StreamWindowBytes:    1024 * 1024,
		HybridFileDownlink:   false,
		HybridThresholdBytes: 96 * 1024,
		CallMaxLifetimeSec:   1800, // proactive rotation every 30 min if >0
	}
}

// Normalize fills missing or out-of-range fields with safe defaults.
func (t *PoolTuning) Normalize() {
	def := DefaultTuning()
	if t.ActivePairs <= 0 {
		t.ActivePairs = def.ActivePairs
	}
	if strings.EqualFold(strings.TrimSpace(t.CallMode), "video") {
		t.CallMode = "video"
	} else {
		t.CallMode = "audio"
	}
	if t.BatchIntervalMs < 2 {
		t.BatchIntervalMs = def.BatchIntervalMs
	}
	if t.MaxChunkBytes < 512 {
		t.MaxChunkBytes = def.MaxChunkBytes
	}
	if t.MaxChunkBytes > 32768 {
		t.MaxChunkBytes = 32768
	}
	if t.MaxPPS <= 0 {
		t.MaxPPS = def.MaxPPS
	}
	if t.MaxInflight <= 0 {
		if t.CallMode == "video" {
			t.MaxInflight = 5
		} else {
			t.MaxInflight = def.MaxInflight
		}
	}
	if t.MaxInflight > 8 {
		t.MaxInflight = 8
	}
	if t.StreamWindowBytes < 64*1024 {
		t.StreamWindowBytes = def.StreamWindowBytes
	}
	if t.HybridThresholdBytes < 16*1024 {
		t.HybridThresholdBytes = def.HybridThresholdBytes
	}
	if t.CallMaxLifetimeSec < 0 {
		t.CallMaxLifetimeSec = 0
	}
}

// ClientBundle is the unified configuration exported from the server for Android / CLI clients.
type ClientBundle struct {
	Version        int              `json:"version"`
	PSK            string           `json:"psk"`
	APIID          int              `json:"api_id,omitempty"`
	APIHash        string           `json:"api_hash,omitempty"`
	Proxies        []string         `json:"proxies,omitempty"`
	ServerPeers    []ServerPeer     `json:"server_peers"`
	ClientSessions []AccountSession `json:"client_sessions,omitempty"`
	Tuning         PoolTuning       `json:"tuning"`
}

// Storage adapts AccountSession to gotd's session.Storage, keeping GotdSession updated in memory and optionally on disk.
type Storage struct {
	mu      sync.RWMutex
	account *AccountSession
	persist bool
}

// NewStorage wraps an AccountSession as a gotd session.Storage.
func NewStorage(acc *AccountSession, persistToFile bool) *Storage {
	return &Storage{
		account: acc,
		persist: persistToFile,
	}
}

// LoadSession implements session.Storage.
func (s *Storage) LoadSession(_ context.Context) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.account == nil || len(s.account.GotdSession) == 0 {
		return nil, session.ErrNotFound
	}
	cp := make([]byte, len(s.account.GotdSession))
	copy(cp, s.account.GotdSession)
	return cp, nil
}

// StoreSession implements session.Storage.
func (s *Storage) StoreSession(_ context.Context, data []byte) error {
	s.mu.Lock()
	if s.account == nil {
		s.account = &AccountSession{}
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	s.account.GotdSession = json.RawMessage(cp)

	// Extract DCID automatically if present in gotd session JSON.
	var probe struct {
		Data struct {
			DC int `json:"DC"`
		} `json:"Data"`
	}
	if err := json.Unmarshal(cp, &probe); err == nil && probe.Data.DC > 0 {
		s.account.DCID = probe.Data.DC
	}

	path := s.account.filePath
	shouldSave := s.persist && path != ""
	var snapshot AccountSession
	if shouldSave {
		snapshot = *s.account
	}
	s.mu.Unlock()

	if shouldSave {
		return SaveAccountFile(path, &snapshot)
	}
	return nil
}

// Account returns a thread-safe snapshot of the underlying AccountSession.
func (s *Storage) Account() AccountSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.account == nil {
		return AccountSession{}
	}
	return *s.account
}

// UpdateMeta updates metadata fields and persists if file-backed.
func (s *Storage) UpdateMeta(fn func(acc *AccountSession)) error {
	s.mu.Lock()
	if s.account == nil {
		s.account = &AccountSession{}
	}
	fn(s.account)
	path := s.account.filePath
	shouldSave := s.persist && path != ""
	var snapshot AccountSession
	if shouldSave {
		snapshot = *s.account
	}
	s.mu.Unlock()

	if shouldSave {
		return SaveAccountFile(path, &snapshot)
	}
	return nil
}

// SetFilePath binds a disk path to an AccountSession for persistence.
func (a *AccountSession) SetFilePath(path string) {
	a.filePath = path
}

// FilePath returns the disk path if loaded from disk.
func (a *AccountSession) FilePath() string {
	return a.filePath
}

// SaveAccountFile writes an AccountSession atomically to path with 0600 permissions.
func SaveAccountFile(path string, acc *AccountSession) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// FromSessionData encodes gotd session.Data into an AccountSession.
func FromSessionData(ctx context.Context, data *session.Data, meta AccountSession) (*AccountSession, error) {
	mem := new(session.StorageMemory)
	loader := session.Loader{Storage: mem}
	if err := loader.Save(ctx, data); err != nil {
		return nil, fmt.Errorf("tgsession: encode session data: %w", err)
	}
	raw, err := mem.LoadSession(ctx)
	if err != nil {
		return nil, err
	}
	meta.GotdSession = json.RawMessage(raw)
	if data.DC > 0 {
		meta.DCID = data.DC
	}
	return &meta, nil
}

// ImportRawAuthKey constructs an AccountSession from a 256-byte auth_key (hex or base64) and DC ID (1..5).
func ImportRawAuthKey(ctx context.Context, dcID int, authKeyStr string, addr string) (*AccountSession, error) {
	if dcID < 1 || dcID > 5 {
		return nil, fmt.Errorf("tgsession: invalid dc_id %d (must be 1..5)", dcID)
	}
	authKeyStr = strings.TrimSpace(authKeyStr)
	var key []byte
	var err error
	if len(authKeyStr) == 512 {
		key, err = hex.DecodeString(authKeyStr)
	} else {
		key, err = base64.StdEncoding.DecodeString(authKeyStr)
		if err != nil {
			key, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(authKeyStr, "="))
		}
	}
	if err != nil || len(key) != 256 {
		return nil, fmt.Errorf("tgsession: auth_key must decode to 256 bytes (got %d, err=%v)", len(key), err)
	}
	if addr == "" {
		addr = DefaultDCAddr(dcID)
	}
	h := sha1.Sum(key)
	var keyID [8]byte
	copy(keyID[:], h[12:20])

	data := &session.Data{
		DC:        dcID,
		Addr:      addr,
		AuthKey:   key,
		AuthKeyID: keyID[:],
	}
	return FromSessionData(ctx, data, AccountSession{DCID: dcID})
}

// ImportTelethonString parses a Telethon StringSession ("1...") into an AccountSession.
func ImportTelethonString(ctx context.Context, str string) (*AccountSession, error) {
	s := strings.TrimSpace(str)
	if len(s) < 10 || s[0] != '1' {
		return nil, errors.New("tgsession: unsupported Telethon StringSession prefix (expected version '1')")
	}
	payload := s[1:]
	// Pad base64url if needed.
	if rem := len(payload) % 4; rem != 0 {
		payload += strings.Repeat("=", 4-rem)
	}
	raw, err := base64.URLEncoding.DecodeString(payload)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil, fmt.Errorf("tgsession: decode Telethon StringSession: %w", err)
		}
	}
	// Format: [1B dc_id][4B IPv4 or 16B IPv6][2B big-endian port][256B auth_key]
	if len(raw) != 1+4+2+256 && len(raw) != 1+16+2+256 {
		return nil, fmt.Errorf("tgsession: unexpected Telethon StringSession byte length %d", len(raw))
	}
	dcID := int(raw[0])
	ipLen := len(raw) - 1 - 2 - 256
	ip := net.IP(raw[1 : 1+ipLen])
	port := binary.BigEndian.Uint16(raw[1+ipLen : 1+ipLen+2])
	authKey := raw[1+ipLen+2:]

	h := sha1.Sum(authKey)
	var keyID [8]byte
	copy(keyID[:], h[12:20])
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))

	data := &session.Data{
		DC:        dcID,
		Addr:      addr,
		AuthKey:   authKey,
		AuthKeyID: keyID[:],
	}
	return FromSessionData(ctx, data, AccountSession{DCID: dcID})
}

// ParseSessionBytes parses a JSON file or Telethon string into one or more AccountSessions.
// Supports:
//  1. AccountSession JSON object ({"gotd_session": ...})
//  2. Array of AccountSession JSON objects ([{...}, {...}])
//  3. ClientBundle JSON object ({"client_sessions": [...]})
//  4. Raw gotd session JSON ({"Version": 1, "Data": {...}})
//  5. Telethon StringSession ("1...")
func ParseSessionBytes(ctx context.Context, raw []byte, fallbackName string) ([]AccountSession, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("tgsession: empty session content")
	}

	// Array of sessions
	if trimmed[0] == '[' {
		var list []AccountSession
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("tgsession: parse session array: %w", err)
		}
		var out []AccountSession
		for i := range list {
			if len(list[i].GotdSession) > 0 {
				if list[i].Name == "" {
					list[i].Name = fmt.Sprintf("%s-%d", fallbackName, i+1)
				}
				out = append(out, list[i])
			}
		}
		if len(out) == 0 {
			return nil, errors.New("tgsession: session array contains 0 valid sessions")
		}
		return out, nil
	}

	if trimmed[0] == '{' {
		// Check if ClientBundle
		var bundleProbe struct {
			ClientSessions []AccountSession `json:"client_sessions"`
			GotdSession    json.RawMessage  `json:"gotd_session"`
			Version        int              `json:"Version"`
			Data           json.RawMessage  `json:"Data"`
		}
		if err := json.Unmarshal(trimmed, &bundleProbe); err != nil {
			return nil, fmt.Errorf("tgsession: invalid JSON: %w", err)
		}
		if len(bundleProbe.GotdSession) > 0 {
			var acc AccountSession
			if err := json.Unmarshal(trimmed, &acc); err != nil {
				return nil, err
			}
			if acc.Name == "" {
				acc.Name = fallbackName
			}
			// Populate DCID from GotdSession if missing
			if acc.DCID == 0 {
				var p struct {
					Data struct {
						DC int `json:"DC"`
					} `json:"Data"`
				}
				if json.Unmarshal(acc.GotdSession, &p) == nil && p.Data.DC > 0 {
					acc.DCID = p.Data.DC
				}
			}
			return []AccountSession{acc}, nil
		}
		if len(bundleProbe.ClientSessions) > 0 {
			return bundleProbe.ClientSessions, nil
		}
		if len(bundleProbe.Data) > 0 && bundleProbe.Version > 0 {
			var p struct {
				Data struct {
					DC int `json:"DC"`
				} `json:"Data"`
			}
			_ = json.Unmarshal(trimmed, &p)
			acc := AccountSession{
				Name:        fallbackName,
				DCID:        p.Data.DC,
				GotdSession: json.RawMessage(trimmed),
			}
			return []AccountSession{acc}, nil
		}
		return nil, errors.New("tgsession: unrecognized JSON session schema")
	}

	// Try Telethon StringSession (one per line)
	var out []AccountSession
	for idx, line := range strings.Split(string(trimmed), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		acc, err := ImportTelethonString(ctx, line)
		if err != nil {
			return nil, err
		}
		acc.Name = fmt.Sprintf("%s-%d", fallbackName, idx+1)
		out = append(out, *acc)
	}
	if len(out) == 0 {
		return nil, errors.New("tgsession: no sessions found")
	}
	return out, nil
}

// LoadFromPath loads sessions from a .json file, .zip archive, or directory containing session files.
func LoadFromPath(ctx context.Context, path string) ([]AccountSession, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	if info.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		var all []AccountSession
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			ext := strings.ToLower(filepath.Ext(name))
			if ext != ".json" && ext != ".session" && ext != ".txt" && ext != ".zip" {
				continue
			}
			full := filepath.Join(path, name)
			sub, err := LoadFromPath(ctx, full)
			if err != nil {
				continue
			}
			all = append(all, sub...)
		}
		if len(all) == 0 {
			return nil, fmt.Errorf("tgsession: no valid session files in directory %s", path)
		}
		return all, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if strings.EqualFold(filepath.Ext(path), ".zip") || (len(raw) > 4 && bytes.Equal(raw[:4], []byte("PK\x03\x04"))) {
		return LoadFromZipBytes(ctx, raw)
	}

	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	list, err := ParseSessionBytes(ctx, raw, base)
	if err != nil {
		return nil, err
	}
	if len(list) == 1 {
		list[0].SetFilePath(path)
	}
	return list, nil
}

// LoadFromZipBytes extracts all session files and/or client-bundle.json from a ZIP archive.
func LoadFromZipBytes(ctx context.Context, zipBytes []byte) ([]AccountSession, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("tgsession: open zip: %w", err)
	}
	var all []AccountSession
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(f.Name))
		if ext != ".json" && ext != ".txt" && ext != ".session" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(rc, 16*1024*1024))
		_ = rc.Close()
		if err != nil {
			continue
		}
		base := strings.TrimSuffix(filepath.Base(f.Name), filepath.Ext(f.Name))
		parsed, err := ParseSessionBytes(ctx, content, base)
		if err == nil {
			all = append(all, parsed...)
		}
	}
	if len(all) == 0 {
		return nil, errors.New("tgsession: no valid sessions found inside ZIP archive")
	}
	return all, nil
}

// ParseClientBundleBytes parses either a client-bundle.json or a client-bundle.zip (containing bundle.json + session files).
func ParseClientBundleBytes(ctx context.Context, data []byte) (*ClientBundle, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 4 && bytes.Equal(trimmed[:4], []byte("PK\x03\x04")) {
		zr, err := zip.NewReader(bytes.NewReader(trimmed), int64(len(trimmed)))
		if err != nil {
			return nil, fmt.Errorf("tgsession: open bundle zip: %w", err)
		}
		var bundle *ClientBundle
		var extraSessions []AccountSession
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, err := io.ReadAll(io.LimitReader(rc, 16*1024*1024))
			_ = rc.Close()
			if err != nil {
				continue
			}
			var cand ClientBundle
			if json.Unmarshal(b, &cand) == nil && cand.PSK != "" && (len(cand.ServerPeers) > 0 || cand.Version > 0) {
				cp := cand
				bundle = &cp
				continue
			}
			base := strings.TrimSuffix(filepath.Base(f.Name), filepath.Ext(f.Name))
			if sess, err := ParseSessionBytes(ctx, b, base); err == nil {
				extraSessions = append(extraSessions, sess...)
			}
		}
		if bundle == nil {
			return nil, errors.New("tgsession: ZIP does not contain a valid client-bundle.json (missing psk/server_peers)")
		}
		bundle.ClientSessions = append(bundle.ClientSessions, extraSessions...)
		bundle.Tuning.Normalize()
		return bundle, nil
	}

	var bundle ClientBundle
	if err := json.Unmarshal(trimmed, &bundle); err != nil {
		return nil, fmt.Errorf("tgsession: parse client bundle JSON: %w", err)
	}
	if bundle.PSK == "" {
		return nil, errors.New("tgsession: client bundle missing psk")
	}
	bundle.Tuning.Normalize()
	return &bundle, nil
}

// ExportClientBundleZip packages a ClientBundle and optional separate session JSON files into a .zip archive.
func ExportClientBundleZip(bundle *ClientBundle) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// Write client-bundle.json (keeping embedded sessions as well or separate files for easy inspection)
	bundleCopy := *bundle
	sessions := bundleCopy.ClientSessions
	bundleCopy.ClientSessions = nil // store sessions neatly under sessions/*.json inside the zip

	rawBundle, err := json.MarshalIndent(bundleCopy, "", "  ")
	if err != nil {
		return nil, err
	}
	w, err := zw.Create("client-bundle.json")
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append(rawBundle, '\n')); err != nil {
		return nil, err
	}

	for i, s := range sessions {
		name := s.Name
		if name == "" {
			if s.Username != "" {
				name = s.Username
			} else if s.UserID != 0 {
				name = fmt.Sprintf("user_%d", s.UserID)
			} else {
				name = fmt.Sprintf("client_%02d", i+1)
			}
		}
		name = filepath.Base(name)
		rawSess, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return nil, err
		}
		sw, err := zw.Create(fmt.Sprintf("sessions/%02d_%s.json", i+1, name))
		if err != nil {
			return nil, err
		}
		if _, err := sw.Write(append(rawSess, '\n')); err != nil {
			return nil, err
		}
	}

	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
