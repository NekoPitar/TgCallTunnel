package mtproxy

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gotd/td/mtproxy"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/transport"
)

// ProxyConfig represents a parsed MTProto proxy configuration.
type ProxyConfig struct {
	RawLink    string             `json:"raw_link"`
	Server     string             `json:"server"`
	Port       int                `json:"port"`
	SecretHex  string             `json:"secret_hex"`
	SecretRaw  []byte             `json:"-"`
	SecretType mtproxy.SecretType `json:"secret_type"`
	CloakHost  string             `json:"cloak_host,omitempty"`
}

// Addr returns host:port formatted for net.Dial.
func (p ProxyConfig) Addr() string {
	return net.JoinHostPort(p.Server, strconv.Itoa(p.Port))
}

// ModeLabel returns a human-readable description of the MTProxy mode.
func (p ProxyConfig) ModeLabel() string {
	switch p.SecretType {
	case mtproxy.TLS:
		if p.CloakHost != "" {
			return fmt.Sprintf("Fake-TLS (%s)", p.CloakHost)
		}
		return "Fake-TLS"
	case mtproxy.Secured:
		return "Secured (dd)"
	case mtproxy.Simple:
		return "Simple"
	default:
		return "MTProto"
	}
}

// NormalizedLink returns a canonical https://t.me/proxy?... link.
func (p ProxyConfig) NormalizedLink() string {
	q := url.Values{}
	q.Set("server", p.Server)
	q.Set("port", strconv.Itoa(p.Port))
	q.Set("secret", p.SecretHex)
	return "https://t.me/proxy?" + q.Encode()
}

type cachedProxyIP struct {
	ip        string
	updatedAt time.Time
}

var (
	proxyIPCacheMu sync.RWMutex
	proxyIPCache   = make(map[string]cachedProxyIP) // host -> last working IP
)

func resolveAndCacheHost(ctx context.Context, host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	ips, err := net.DefaultResolver.LookupIPAddr(lctx, host)
	cancel()
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = fmt.Errorf("no IP addresses for %s", host)
		}
		return "", err
	}
	chosen := ""
	for _, ip := range ips {
		if v4 := ip.IP.To4(); v4 != nil {
			chosen = v4.String()
			break
		}
	}
	if chosen == "" {
		chosen = ips[0].IP.String()
	}
	proxyIPCacheMu.Lock()
	proxyIPCache[host] = cachedProxyIP{ip: chosen, updatedAt: time.Now()}
	proxyIPCacheMu.Unlock()
	return chosen, nil
}

// WarmupDNSCache resolves all proxy hostnames BEFORE Android VpnService establishes TUN
// so subsequent MTProto dials work even when ISP/Android DNS is disrupted during VPN startup.
func WarmupDNSCache(ctx context.Context, proxies []ProxyConfig) {
	for _, p := range proxies {
		if p.Server != "" && net.ParseIP(p.Server) == nil {
			_, _ = resolveAndCacheHost(ctx, p.Server)
		}
	}
}

func tuneProxyConn(c net.Conn) net.Conn {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
		_ = tc.SetReadBuffer(512 * 1024)
		_ = tc.SetWriteBuffer(512 * 1024)
	}
	return c
}

func newCachingProxyDial(base dcs.DialFunc) dcs.DialFunc {
	if base == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second}
		base = d.DialContext
	}
	dialTuned := func(ctx context.Context, network, target string) (net.Conn, error) {
		c, err := base(ctx, network, target)
		if err != nil {
			return nil, err
		}
		return tuneProxyConn(c), nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(host) != nil {
			return dialTuned(ctx, network, addr)
		}

		// 1. Prefer recently cached IP (<10m) immediately so VPN DNS switches never stall dials.
		proxyIPCacheMu.RLock()
		entry, ok := proxyIPCache[host]
		proxyIPCacheMu.RUnlock()
		if ok && entry.ip != "" && time.Since(entry.updatedAt) < 10*time.Minute {
			conn, derr := dialTuned(ctx, network, net.JoinHostPort(entry.ip, port))
			if derr == nil {
				return conn, nil
			}
			// Cached IP failed -> try fresh DNS lookup in case proxy IP rotated.
			if fresh, rerr := resolveAndCacheHost(ctx, host); rerr == nil && fresh != entry.ip {
				return dialTuned(ctx, network, net.JoinHostPort(fresh, port))
			}
			return nil, derr
		}

		// 2. Otherwise resolve fresh and cache; fall back to stale cache if DNS fails.
		if fresh, rerr := resolveAndCacheHost(ctx, host); rerr == nil {
			return dialTuned(ctx, network, net.JoinHostPort(fresh, port))
		}
		if ok && entry.ip != "" {
			return dialTuned(ctx, network, net.JoinHostPort(entry.ip, port))
		}
		return dialTuned(ctx, network, addr)
	}
}

// Resolver builds a gotd dcs.Resolver routing all Telegram DCs via this MTProxy.
func (p ProxyConfig) Resolver(dial dcs.DialFunc) (dcs.Resolver, error) {
	sec := p.SecretRaw
	if len(sec) == 0 && p.SecretHex != "" {
		var err error
		sec, err = DecodeSecret(p.SecretHex)
		if err != nil {
			return nil, err
		}
	}
	return dcs.MTProxy(p.Addr(), sec, dcs.MTProxyOptions{
		Dial: newCachingProxyDial(dial),
	})
}

var urlExtractRegex = regexp.MustCompile(`(?i)(?:https?://(?:t\.me|telegram\.me|telegram\.dog)/proxy\?[^\s"'<>]+|tg:(?://)?proxy\?[^\s"'<>]+)`)

// DecodeSecret decodes hex or base64/base64url MTProxy secrets (including Fake-TLS ee... / 7v..., dd..., and 16-byte raw).
func DecodeSecret(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("mtproxy: empty secret")
	}

	// 1. Try standard hex decoding if length is even and all characters are valid hex.
	if len(s)%2 == 0 && isAllHex(s) {
		b, err := hex.DecodeString(s)
		if err == nil {
			if _, err := mtproxy.ParseSecret(b); err == nil {
				return b, nil
			}
		}
	}

	// 2. Try URL-safe and standard base64 (with and without padding), as used by Telegram links for Fake-TLS secrets.
	cleaned := strings.TrimRight(s, "=")
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		target := s
		if enc == base64.RawURLEncoding || enc == base64.RawStdEncoding {
			target = cleaned
		}
		if b, err := enc.DecodeString(target); err == nil {
			if _, err := mtproxy.ParseSecret(b); err == nil {
				return b, nil
			}
		}
	}

	return nil, fmt.Errorf("mtproxy: invalid secret %q", raw)
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

// ParseLink parses a single MTProto proxy link (tg://proxy, t.me/proxy, telegram.dog/proxy, telegram.me/proxy, or host:port:secret).
func ParseLink(raw string) (ProxyConfig, error) {
	input := strings.TrimSpace(raw)
	if input == "" {
		return ProxyConfig{}, errors.New("mtproxy: empty proxy link")
	}

	// Support tg:proxy?... (without double slash, per Telegram Android ProxySettings.java)
	normalized := input
	lower := strings.ToLower(normalized)
	if strings.HasPrefix(lower, "tg:proxy?") {
		qIdx := strings.IndexByte(normalized, '?')
		normalized = "tg://proxy" + normalized[qIdx:]
		lower = strings.ToLower(normalized)
	}

	if strings.HasPrefix(lower, "tg://") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(normalized)
		if err != nil {
			return ProxyConfig{}, fmt.Errorf("mtproxy: invalid URL: %w", err)
		}

		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https":
			host := strings.ToLower(u.Host)
			if host != "t.me" && host != "telegram.me" && host != "telegram.dog" {
				return ProxyConfig{}, fmt.Errorf("mtproxy: unsupported proxy URL host %q", u.Host)
			}
			if !strings.HasPrefix(strings.ToLower(u.Path), "/proxy") {
				return ProxyConfig{}, fmt.Errorf("mtproxy: unsupported proxy path %q (only MTProto /proxy supported)", u.Path)
			}
		case "tg":
			if strings.ToLower(u.Host) != "proxy" {
				return ProxyConfig{}, fmt.Errorf("mtproxy: unsupported tg:// target %q (only tg://proxy supported)", u.Host)
			}
		default:
			return ProxyConfig{}, fmt.Errorf("mtproxy: unsupported scheme %q", u.Scheme)
		}

		q := u.Query()
		server := strings.TrimSpace(q.Get("server"))
		if server == "" {
			server = strings.TrimSpace(q.Get("host"))
		}
		portStr := strings.TrimSpace(q.Get("port"))
		secretStr := strings.TrimSpace(q.Get("secret"))
		// Note: url.Query() treats '+' in base64 secrets as space; restore '+' if present.
		if strings.Contains(u.RawQuery, "+") && strings.Contains(secretStr, " ") {
			secretStr = strings.ReplaceAll(secretStr, " ", "+")
		}
		return buildProxyConfig(input, server, portStr, secretStr)
	}

	// Fallback shorthand: server:port:secret
	parts := strings.Split(input, ":")
	if len(parts) == 3 {
		return buildProxyConfig(input, parts[0], parts[1], parts[2])
	}

	return ProxyConfig{}, fmt.Errorf("mtproxy: unrecognized link format %q", raw)
}

func buildProxyConfig(rawLink, server, portStr, secretStr string) (ProxyConfig, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return ProxyConfig{}, errors.New("mtproxy: missing server parameter")
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port <= 0 || port > 65535 {
		return ProxyConfig{}, fmt.Errorf("mtproxy: invalid port %q", portStr)
	}
	secretBytes, err := DecodeSecret(secretStr)
	if err != nil {
		return ProxyConfig{}, err
	}
	parsedSecret, err := mtproxy.ParseSecret(secretBytes)
	if err != nil {
		return ProxyConfig{}, fmt.Errorf("mtproxy: parse secret: %w", err)
	}

	cfg := ProxyConfig{
		RawLink:    rawLink,
		Server:     server,
		Port:       port,
		SecretHex:  hex.EncodeToString(secretBytes),
		SecretRaw:  secretBytes,
		SecretType: parsedSecret.Type,
		CloakHost:  parsedSecret.CloakHost,
	}
	cfg.RawLink = cfg.NormalizedLink()
	return cfg, nil
}

// ParseMany extracts and deduplicates MTProxy configs from multi-line text, CSV, or free-form messages.
func ParseMany(text string) ([]ProxyConfig, []error) {
	var configs []ProxyConfig
	var errs []error
	seen := make(map[string]struct{})

	addCfg := func(cfg ProxyConfig) {
		key := fmt.Sprintf("%s:%d:%s", strings.ToLower(cfg.Server), cfg.Port, cfg.SecretHex)
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			configs = append(configs, cfg)
		}
	}

	// First extract embedded URLs if text contains prose around links.
	matches := urlExtractRegex.FindAllString(text, -1)
	for _, m := range matches {
		m = strings.TrimRight(m, ".,;)]}")
		cfg, err := ParseLink(m)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		addCfg(cfg)
	}

	// Also split by lines/commas for direct links or host:port:secret entries.
	tokens := strings.FieldsFunc(text, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	})
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "#") {
			continue
		}
		if urlExtractRegex.MatchString(tok) {
			continue // already processed above
		}
		// If prose text surrounded embedded proxy URLs, ignore plain text lines that aren't URLs or host:port:secret.
		if len(matches) > 0 && !strings.Contains(tok, "://") && !(strings.Count(tok, ":") == 2 && !strings.ContainsAny(tok, " \t")) {
			continue
		}
		cfg, err := ParseLink(tok)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		addCfg(cfg)
	}

	return configs, errs
}

// ProbeResult captures the outcome of testing an MTProto proxy against Telegram DCs.
type ProbeResult struct {
	Proxy     ProxyConfig   `json:"proxy"`
	OK        bool          `json:"ok"`
	RTT       time.Duration `json:"rtt_ns"`
	RTTMillis int64         `json:"rtt_ms"`
	ThisDC    int           `json:"this_dc,omitempty"`
	NearestDC int           `json:"nearest_dc,omitempty"`
	Country   string        `json:"country,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// Probe tests an MTProto proxy end-to-end by completing the Fake-TLS/Obfuscated2 + MTProto DH handshake and calling help.getNearestDc.
func Probe(ctx context.Context, cfg ProxyConfig, timeout time.Duration) ProbeResult {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res := ProbeResult{Proxy: cfg}
	resolver, err := cfg.Resolver(nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	client := telegram.NewClient(telegram.TestAppID, telegram.TestAppHash, telegram.Options{
		Resolver:      resolver,
		NoUpdates:     true,
		MaxRetries:    1,
		DialTimeout:   timeout,
		MigrationTimeout: timeout,
	})

	start := time.Now()
	err = client.Run(pctx, func(ctx context.Context) error {
		rpcStart := time.Now()
		dcInfo, err := client.API().HelpGetNearestDC(ctx)
		if err != nil {
			return err
		}
		// Measure crisp RPC round-trip after handshake, or total if desired; let's do a second quick ping via HelpGetNearestDC for true steady-state RTT!
		rpcStart = time.Now()
		if dcInfo2, err2 := client.API().HelpGetNearestDC(ctx); err2 == nil {
			dcInfo = dcInfo2
			res.RTT = time.Since(rpcStart)
		} else {
			res.RTT = time.Since(start)
		}
		res.ThisDC = dcInfo.ThisDC
		res.NearestDC = dcInfo.NearestDC
		res.Country = dcInfo.Country
		return nil
	})
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.OK = true
	res.RTTMillis = res.RTT.Milliseconds()
	if res.RTTMillis == 0 && res.RTT > 0 {
		res.RTTMillis = 1
	}
	return res
}

// Manager manages multiple MTProto proxies with health checking and automatic failover.
type Manager struct {
	mu       sync.RWMutex
	proxies  []ProxyConfig
	current  int
	lastRTT  map[string]int64
	failures map[string]int
	onSwitch func(active ProxyConfig, reason string)
}

// NewManager creates a multi-proxy failover manager.
func NewManager(proxies []ProxyConfig, onSwitch func(active ProxyConfig, reason string)) *Manager {
	cp := make([]ProxyConfig, len(proxies))
	copy(cp, proxies)
	return &Manager{
		proxies:  cp,
		lastRTT:  make(map[string]int64),
		failures: make(map[string]int),
		onSwitch: onSwitch,
	}
}

// Current returns the currently selected MTProxy (or zero value if none configured, meaning direct connection).
func (m *Manager) Current() (ProxyConfig, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.proxies) == 0 {
		return ProxyConfig{}, false
	}
	return m.proxies[m.current%len(m.proxies)], true
}

// CurrentRTTMillis returns the last measured RTT of the active proxy in ms.
func (m *Manager) CurrentRTTMillis() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.proxies) == 0 {
		return 0
	}
	cur := m.proxies[m.current%len(m.proxies)]
	return m.lastRTT[cur.Addr()]
}

// ReportFailure records a transport error on the current proxy and fails over if multiple proxies are available.
func (m *Manager) ReportFailure(addr string, reason string) (ProxyConfig, bool) {
	m.mu.Lock()
	if len(m.proxies) <= 1 {
		m.mu.Unlock()
		return m.Current()
	}
	cur := m.proxies[m.current%len(m.proxies)]
	if addr != "" && cur.Addr() != addr {
		m.mu.Unlock()
		return cur, true
	}
	m.failures[cur.Addr()]++
	m.current = (m.current + 1) % len(m.proxies)
	next := m.proxies[m.current]
	cb := m.onSwitch
	m.mu.Unlock()

	if cb != nil {
		cb(next, reason)
	}
	return next, true
}

// ProbeAndSelectBest probes all configured proxies concurrently and selects the lowest-RTT working proxy.
func (m *Manager) ProbeAndSelectBest(ctx context.Context, timeout time.Duration) []ProbeResult {
	m.mu.RLock()
	list := make([]ProxyConfig, len(m.proxies))
	copy(list, m.proxies)
	m.mu.RUnlock()

	if len(list) == 0 {
		return nil
	}

	results := make([]ProbeResult, len(list))
	var wg sync.WaitGroup
	for i, p := range list {
		wg.Add(1)
		go func(idx int, cfg ProxyConfig) {
			defer wg.Done()
			results[idx] = Probe(ctx, cfg, timeout)
		}(i, p)
	}
	wg.Wait()

	// Sort working proxies first by lowest RTT.
	type indexed struct {
		cfg ProxyConfig
		res ProbeResult
	}
	items := make([]indexed, len(list))
	for i := range list {
		items[i] = indexed{cfg: list[i], res: results[i]}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].res.OK != items[j].res.OK {
			return items[i].res.OK
		}
		if items[i].res.OK && items[j].res.OK {
			return items[i].res.RTT < items[j].res.RTT
		}
		return false
	})

	m.mu.Lock()
	var switched *ProxyConfig
	if len(items) > 0 && items[0].res.OK {
		prevAddr := ""
		if len(m.proxies) > 0 {
			prevAddr = m.proxies[m.current%len(m.proxies)].Addr()
		}
		for i, it := range items {
			m.proxies[i] = it.cfg
			if it.res.OK {
				m.lastRTT[it.cfg.Addr()] = it.res.RTTMillis
				m.failures[it.cfg.Addr()] = 0
			}
		}
		m.current = 0
		if m.proxies[0].Addr() != prevAddr && prevAddr != "" {
			cp := m.proxies[0]
			switched = &cp
		}
	}
	cb := m.onSwitch
	m.mu.Unlock()

	if switched != nil && cb != nil {
		cb(*switched, "auto-selected lowest RTT proxy")
	}
	return results
}

// DynamicResolver returns a dcs.Resolver that always dials through the Manager's currently active proxy,
// automatically failing over to the next proxy on dial/handshake failure.
func (m *Manager) DynamicResolver(dial dcs.DialFunc) dcs.Resolver {
	return &failoverResolver{mgr: m, dial: dial}
}

type failoverResolver struct {
	mgr  *Manager
	dial dcs.DialFunc
}

func (f *failoverResolver) dialWithFailover(ctx context.Context, fn func(r dcs.Resolver) (transport.Conn, error)) (transport.Conn, error) {
	f.mgr.mu.RLock()
	n := len(f.mgr.proxies)
	f.mgr.mu.RUnlock()

	if n == 0 {
		plain := dcs.Plain(dcs.PlainOptions{Dial: f.dial})
		return fn(plain)
	}

	var lastErr error
	for attempt := 0; attempt < n; attempt++ {
		cur, ok := f.mgr.Current()
		if !ok {
			break
		}
		res, err := cur.Resolver(f.dial)
		if err != nil {
			lastErr = err
			f.mgr.ReportFailure(cur.Addr(), err.Error())
			continue
		}
		conn, err := fn(res)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
		f.mgr.ReportFailure(cur.Addr(), err.Error())
	}
	return nil, fmt.Errorf("mtproxy: all %d proxies failed (last: %w)", n, lastErr)
}

func (f *failoverResolver) Primary(ctx context.Context, dc int, list dcs.List) (transport.Conn, error) {
	return f.dialWithFailover(ctx, func(r dcs.Resolver) (transport.Conn, error) {
		return r.Primary(ctx, dc, list)
	})
}

func (f *failoverResolver) MediaOnly(ctx context.Context, dc int, list dcs.List) (transport.Conn, error) {
	return f.dialWithFailover(ctx, func(r dcs.Resolver) (transport.Conn, error) {
		return r.MediaOnly(ctx, dc, list)
	})
}

func (f *failoverResolver) CDN(ctx context.Context, dc int, list dcs.List) (transport.Conn, error) {
	return f.dialWithFailover(ctx, func(r dcs.Resolver) (transport.Conn, error) {
		return r.CDN(ctx, dc, list)
	})
}
