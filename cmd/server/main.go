package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gotd/td/telegram"

	"tgcalltunnel/pkg/crypto"
	"tgcalltunnel/pkg/pool"
	"tgcalltunnel/pkg/tgauth"
	"tgcalltunnel/pkg/tgsession"
	"tgcalltunnel/pkg/tgtransport"
)

const (
	defaultConfigPath = "/etc/tgcalltunnel/server.json"
)

// ServerConfig represents /etc/tgcalltunnel/server.json.
type ServerConfig struct {
	PSK               string                 `json:"psk"`
	APIID             int                    `json:"api_id,omitempty"`
	APIHash           string                 `json:"api_hash,omitempty"`
	SessionsDir       string                 `json:"sessions_dir"`
	ClientSessionsDir string                 `json:"client_sessions_dir"`
	SessionFiles      []string               `json:"session_files"`
	KnownClientPeers  []tgsession.ServerPeer `json:"known_client_peers,omitempty"`
	AllowedClientIDs  []int64                `json:"allowed_client_ids,omitempty"`
	ServerProxy       string                 `json:"server_proxy,omitempty"`
	DefaultProxies    []string               `json:"default_proxies"`
	Tuning            tgsession.PoolTuning   `json:"tuning"`
}

// ServerAccountSummary describes a server Telegram session stored on the VPS for Android SSH management.
type ServerAccountSummary struct {
	FileName string `json:"file_name"`
	Name     string `json:"name"`
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	Phone    string `json:"phone"`
	DCID     int    `json:"dc_id"`
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime)

	// Multicall support: if invoked via symlink /usr/local/bin/tgcall-auth, run auth mode directly!
	if filepath.Base(os.Args[0]) == "tgcall-auth" {
		cmdAuthSubcommand(os.Args[1:])
		return
	}

	subcmd := "run"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcmd = args[0]
		args = args[1:]
	}

	switch subcmd {
	case "run":
		cmdRun(args)
	case "init-config":
		cmdInitConfig(args)
	case "add-sessions":
		cmdAddSessions(args)
	case "export-bundle":
		cmdExportBundle(args)
	case "list":
		cmdListSessions(args)
	case "status-json":
		cmdStatusJSON(args)
	case "delete-session":
		cmdDeleteSession(args)
	case "register-peers":
		cmdRegisterPeers(args)
	case "auth":
		cmdAuthSubcommand(args)
	default:
		fmt.Fprintf(os.Stderr, "Использование: tgcall-server [run|init-config|add-sessions|export-bundle|list|status-json|delete-session|register-peers|auth] [флаги]\n")
		os.Exit(1)
	}
}

func cmdAuthSubcommand(args []string) {
	fs := flag.NewFlagSet("auth", flag.ExitOnError)
	jsonInteractive := fs.Bool("json-interactive", false, "Машиночитаемый интерактивный режим")
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	apiID := fs.Int("api-id", 0, "Telegram API ID")
	apiHash := fs.String("api-hash", "", "Telegram API Hash")
	phone := fs.String("phone", "", "Номер телефона")
	proxyLink := fs.String("proxy", "", "MTProto прокси")
	role := fs.String("role", "server", "Роль аккаунта (server|client)")
	name := fs.String("name", "", "Имя аккаунта")
	setUsername := fs.String("set-username", "", "Желаемый @username")
	autoUsername := fs.Bool("auto-username", false, "Сгенерировать @username автоматически, если отсутствует")
	configurePrivacy := fs.Bool("configure-privacy", true, "Настроить приватность звонков")
	outPath := fs.String("out", "", "Точный путь файла сессии")
	outDir := fs.String("out-dir", "", "Папка сохранения сессии")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Persist APIID/APIHash into server.json if provided and not yet saved, or pull fallback from server.json
	if cfg, err := loadOrInitConfig(*cfgPath, true); err == nil {
		if *apiID == 0 && cfg.APIID != 0 {
			*apiID = cfg.APIID
		}
		if *apiHash == "" && cfg.APIHash != "" {
			*apiHash = cfg.APIHash
		}
		if *apiID != 0 && *apiHash != "" && (cfg.APIID != *apiID || cfg.APIHash != *apiHash) {
			cfg.APIID = *apiID
			cfg.APIHash = *apiHash
			_ = saveConfig(*cfgPath, cfg)
		}
		if *outPath == "" && *outDir == "" {
			if strings.EqualFold(*role, "client") {
				*outDir = cfg.ClientSessionsDir
			} else {
				*outDir = cfg.SessionsDir
			}
		}
	}

	if !*jsonInteractive {
		log.Fatal("[AUTH] Используйте флаг -json-interactive (или отдельный CLI tgcall-auth)")
	}

	err := tgauth.RunInteractiveAuth(ctx, tgauth.InteractiveOptions{
		APIID:            *apiID,
		APIHash:          *apiHash,
		Phone:            *phone,
		Role:             *role,
		Name:             *name,
		ProxyLink:        *proxyLink,
		SetUsername:      *setUsername,
		AutoUsername:     *autoUsername,
		ConfigurePrivacy: *configurePrivacy,
		OutFile:          *outPath,
		OutDir:           *outDir,
		Stdin:            os.Stdin,
		Stdout:           os.Stdout,
	})
	if err != nil {
		os.Exit(1)
	}
}

func cmdStatusJSON(args []string) {
	fs := flag.NewFlagSet("status-json", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	_ = fs.Parse(args)

	ctx := context.Background()
	cfg, err := loadOrInitConfig(*cfgPath, true)
	if err != nil {
		log.Fatalf("[STATUS] %v", err)
	}

	sessions := loadAllServerSessions(ctx, cfg)
	summaries := make([]ServerAccountSummary, 0, len(sessions))
	peers := make([]tgsession.ServerPeer, 0, len(sessions))

	for _, s := range sessions {
		fn := ""
		if s.FilePath() != "" {
			fn = filepath.Base(s.FilePath())
		}
		summaries = append(summaries, ServerAccountSummary{
			FileName: fn,
			Name:     s.Name,
			UserID:   s.UserID,
			Username: s.Username,
			Phone:    s.Phone,
			DCID:     s.DCID,
		})
		if s.UserID != 0 || s.Username != "" {
			peers = append(peers, tgsession.ServerPeer{
				Name:     s.Name,
				UserID:   s.UserID,
				Username: s.Username,
				Phone:    s.Phone,
				DCID:     s.DCID,
			})
		}
	}

	payload := map[string]interface{}{
		"psk":             cfg.PSK,
		"api_id":          cfg.APIID,
		"api_hash":        cfg.APIHash,
		"sessions_dir":    cfg.SessionsDir,
		"default_proxies": cfg.DefaultProxies,
		"tuning":          cfg.Tuning,
		"server_sessions": summaries,
		"server_peers":    peers,
	}
	b, _ := json.Marshal(payload)
	fmt.Printf("SERVER_STATUS_JSON|%s\n", string(b))
}

func cmdDeleteSession(args []string) {
	fs := flag.NewFlagSet("delete-session", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	target := fs.String("target", "", "Имя файла (.json) или user_id для удаления")
	_ = fs.Parse(args)

	t := strings.TrimSpace(*target)
	if t == "" {
		log.Fatal("[DELETE] Укажите -target <file_name или user_id>")
	}
	cfg, err := loadOrInitConfig(*cfgPath, false)
	if err != nil {
		log.Fatalf("[DELETE] %v", err)
	}

	// Match by exact filename in SessionsDir or by UserID
	wantUID, _ := strconv.ParseInt(t, 10, 64)
	entries, err := os.ReadDir(cfg.SessionsDir)
	if err != nil {
		log.Fatalf("[DELETE] read %s: %v", cfg.SessionsDir, err)
	}

	deleted := 0
	ctx := context.Background()
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		full := filepath.Join(cfg.SessionsDir, ent.Name())
		if ent.Name() == filepath.Base(t) {
			if err := os.Remove(full); err == nil {
				deleted++
			}
			continue
		}
		if wantUID != 0 {
			if list, lerr := tgsession.LoadFromPath(ctx, full); lerr == nil {
				for _, s := range list {
					if s.UserID == wantUID {
						if err := os.Remove(full); err == nil {
							deleted++
						}
						break
					}
				}
			}
		}
	}

	if deleted == 0 {
		log.Fatalf("[DELETE] Сессия %q не найдена в %s", t, cfg.SessionsDir)
	}
	fmt.Printf("DELETED_OK|%d\n", deleted)
}

func cmdRegisterPeers(args []string) {
	fs := flag.NewFlagSet("register-peers", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	peersFile := fs.String("peers-file", "", "JSON-файл со списком клиентских пиров (если пусто — читает stdin)")
	_ = fs.Parse(args)

	var raw []byte
	var err error
	if strings.TrimSpace(*peersFile) != "" {
		raw, err = os.ReadFile(*peersFile)
	} else {
		raw, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		log.Fatalf("[PEERS] Ошибка чтения списка пиров: %v", err)
	}

	var incoming []tgsession.ServerPeer
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &incoming); err != nil {
			log.Fatalf("[PEERS] Некорректный JSON списка пиров: %v", err)
		}
	}

	cfg, err := loadOrInitConfig(*cfgPath, true)
	if err != nil {
		log.Fatalf("[PEERS] Ошибка загрузки %s: %v", *cfgPath, err)
	}

	byKey := make(map[string]tgsession.ServerPeer)
	peerKey := func(p tgsession.ServerPeer) string {
		if p.UserID != 0 {
			return fmt.Sprintf("id:%d", p.UserID)
		}
		if u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(p.Username), "@")); u != "" {
			return "u:" + u
		}
		return "p:" + strings.TrimPrefix(strings.TrimSpace(p.Phone), "+")
	}
	for _, existing := range cfg.KnownClientPeers {
		k := peerKey(existing)
		if k != "p:" {
			byKey[k] = existing
		}
	}
	for _, p := range incoming {
		p.Username = strings.TrimPrefix(strings.TrimSpace(p.Username), "@")
		p.Phone = strings.TrimSpace(p.Phone)
		if p.UserID == 0 && p.Username == "" && p.Phone == "" {
			continue
		}
		k := peerKey(p)
		if prev, ok := byKey[k]; ok {
			if p.UserID == 0 {
				p.UserID = prev.UserID
			}
			if p.Username == "" {
				p.Username = prev.Username
			}
			if p.Phone == "" {
				p.Phone = prev.Phone
			}
			if p.Name == "" {
				p.Name = prev.Name
			}
			if p.DCID == 0 {
				p.DCID = prev.DCID
			}
		}
		byKey[k] = p
	}

	merged := make([]tgsession.ServerPeer, 0, len(byKey))
	for _, v := range byKey {
		merged = append(merged, v)
	}
	cfg.KnownClientPeers = merged
	if err := saveConfig(*cfgPath, cfg); err != nil {
		log.Fatalf("[PEERS] Ошибка сохранения %s: %v", *cfgPath, err)
	}
	fmt.Printf("PEERS_REGISTERED|%d\n", len(merged))
}

func loadOrInitConfig(path string, autoCreate bool) (*ServerConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) || !autoCreate {
			return nil, err
		}
		psk, gerr := crypto.GeneratePSK()
		if gerr != nil {
			return nil, gerr
		}
		baseDir := filepath.Dir(path)
		cfg := &ServerConfig{
			PSK:               psk,
			APIID:             0,
			APIHash:           "",
			SessionsDir:       filepath.Join(baseDir, "sessions"),
			ClientSessionsDir: filepath.Join(baseDir, "client_sessions"),
			SessionFiles:      []string{},
			AllowedClientIDs:  []int64{},
			DefaultProxies:    []string{},
			Tuning:            tgsession.DefaultTuning(),
		}
		if err := saveConfig(path, cfg); err != nil {
			return nil, err
		}
		_ = os.MkdirAll(cfg.SessionsDir, 0700)
		_ = os.MkdirAll(cfg.ClientSessionsDir, 0700)
		return cfg, nil
	}

	var cfg ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.PSK == "" {
		psk, err := crypto.GeneratePSK()
		if err != nil {
			return nil, err
		}
		cfg.PSK = psk
		_ = saveConfig(path, &cfg)
	}
	if cfg.SessionsDir == "" {
		cfg.SessionsDir = filepath.Join(filepath.Dir(path), "sessions")
	}
	if cfg.ClientSessionsDir == "" {
		cfg.ClientSessionsDir = filepath.Join(filepath.Dir(path), "client_sessions")
	}
	// Seamlessly upgrade legacy v1.1.4 (25ms/8KB/12pps) or aggressive v1.2.0 (10ms/16KB/20pps/6) defaults to stable v1.2.1 defaults!
	isV114Default := cfg.Tuning.BatchIntervalMs == 25 &&
		cfg.Tuning.MaxChunkBytes == 8192 &&
		cfg.Tuning.MaxPPS == 12.0 &&
		cfg.Tuning.StreamWindowBytes == 262144
	isV120Default := cfg.Tuning.BatchIntervalMs == 10 &&
		cfg.Tuning.MaxChunkBytes == 16384 &&
		cfg.Tuning.MaxPPS == 20.0 &&
		(cfg.Tuning.MaxInflight == 6 || cfg.Tuning.MaxInflight == 0)
	if isV114Default || isV120Default {
		def := tgsession.DefaultTuning()
		cfg.Tuning.BatchIntervalMs = def.BatchIntervalMs
		cfg.Tuning.MaxChunkBytes = def.MaxChunkBytes
		cfg.Tuning.MaxPPS = def.MaxPPS
		cfg.Tuning.MaxInflight = def.MaxInflight
		cfg.Tuning.StreamWindowBytes = def.StreamWindowBytes
		_ = saveConfig(path, &cfg)
	}
	cfg.Tuning.Normalize()
	return &cfg, nil
}

func saveConfig(path string, cfg *ServerConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadAllServerSessions(ctx context.Context, cfg *ServerConfig) []tgsession.AccountSession {
	var all []tgsession.AccountSession
	seen := make(map[string]bool)

	addList := func(list []tgsession.AccountSession) {
		for _, s := range list {
			key := fmt.Sprintf("%d|%s", s.UserID, string(s.GotdSession))
			if s.UserID != 0 {
				key = fmt.Sprintf("uid:%d", s.UserID)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			all = append(all, s)
		}
	}

	if cfg.SessionsDir != "" {
		entries, err := os.ReadDir(cfg.SessionsDir)
		if err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				full := filepath.Join(cfg.SessionsDir, ent.Name())
				if list, lerr := tgsession.LoadFromPath(ctx, full); lerr == nil {
					for i := range list {
						if list[i].FilePath() == "" {
							list[i].SetFilePath(full)
						}
					}
					addList(list)
				}
			}
		}
	}
	for _, f := range cfg.SessionFiles {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if list, err := tgsession.LoadFromPath(ctx, f); err == nil {
			addList(list)
		} else {
			log.Printf("[SERVER] Предупреждение: не удалось прочитать сессию %s: %v", f, err)
		}
	}
	return all
}

func cmdInitConfig(args []string) {
	fs := flag.NewFlagSet("init-config", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	forcePSK := fs.Bool("regen-psk", false, "Перегенерировать новый PSK")
	_ = fs.Parse(args)

	cfg, err := loadOrInitConfig(*cfgPath, true)
	if err != nil {
		log.Fatalf("[INIT] Ошибка создания конфига: %v", err)
	}
	if *forcePSK {
		psk, err := crypto.GeneratePSK()
		if err != nil {
			log.Fatalf("[INIT] Ошибка генерации PSK: %v", err)
		}
		cfg.PSK = psk
		if err := saveConfig(*cfgPath, cfg); err != nil {
			log.Fatalf("[INIT] Ошибка сохранения конфига: %v", err)
		}
	}
	_ = os.MkdirAll(cfg.SessionsDir, 0700)
	_ = os.MkdirAll(cfg.ClientSessionsDir, 0700)

	fmt.Printf("✅ Конфиг сервера готов: %s\n", *cfgPath)
	fmt.Printf("   Папка серверных сессий:  %s\n", cfg.SessionsDir)
	fmt.Printf("   Папка клиентских сессий: %s\n", cfg.ClientSessionsDir)
	fmt.Printf("   PSK (256-bit):           %s\n", cfg.PSK)
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	_ = fs.Parse(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := loadOrInitConfig(*cfgPath, true)
	if err != nil {
		log.Fatalf("[SERVER] Ошибка загрузки %s: %v", *cfgPath, err)
	}

	sessions := loadAllServerSessions(ctx, cfg)
	log.Println("[SERVER] ══════════════════════════════════════════════════")
	log.Printf("[SERVER] TgCallTunnel Server запущен (config=%s)", *cfgPath)
	log.Printf("[SERVER] Загружено серверных сессий: %d (папка: %s)", len(sessions), cfg.SessionsDir)
	log.Printf("[SERVER] Батчинг: %d мс | MaxChunk: %d Б | MaxPPS: %.1f | Inflight: %d | ARQ v2 | HybridFile: %v (>%d КБ)",
		cfg.Tuning.BatchIntervalMs, cfg.Tuning.MaxChunkBytes, cfg.Tuning.MaxPPS, cfg.Tuning.MaxInflight,
		cfg.Tuning.HybridFileDownlink, cfg.Tuning.HybridThresholdBytes/1024)
	log.Println("[SERVER] ══════════════════════════════════════════════════")

	knownClients := append([]tgsession.ServerPeer{}, cfg.KnownClientPeers...)
	if cfg.ClientSessionsDir != "" {
		if clist, cerr := tgsession.LoadFromPath(ctx, cfg.ClientSessionsDir); cerr == nil {
			for _, cs := range clist {
				if cs.UserID != 0 || cs.Username != "" || cs.Phone != "" {
					knownClients = append(knownClients, tgsession.ServerPeer{
						Name:     cs.Name,
						UserID:   cs.UserID,
						Username: cs.Username,
						Phone:    cs.Phone,
						DCID:     cs.DCID,
					})
				}
			}
		}
	}

	srvPool, err := pool.NewServerPool(ctx, pool.ServerPoolOptions{
		PSK:              cfg.PSK,
		APIID:            cfg.APIID,
		APIHash:          cfg.APIHash,
		Sessions:         sessions,
		KnownClientPeers: knownClients,
		AllowedClientIDs: cfg.AllowedClientIDs,
		Tuning:           cfg.Tuning,
		ProxyLink:        cfg.ServerProxy,
	})
	if err != nil {
		log.Fatalf("[SERVER] Ошибка инициализации пула: %v", err)
	}

	if err := srvPool.Run(); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("[SERVER] Завершён с ошибкой: %v", err)
	}
	log.Println("[SERVER] Остановлен корректно")
}

func cmdAddSessions(args []string) {
	fs := flag.NewFlagSet("add-sessions", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	role := fs.String("role", "server", "Куда импортировать пачку: server или client")
	srcPath := fs.String("src", "", "Путь к .json / .zip / папке / файлу Telethon StringSession")
	verify := fs.Bool("verify", true, "Проверить каждую сессию онлайн, получить user_id/dc_id и настроить приватность звонков")
	_ = fs.Parse(args)

	if *srcPath == "" && fs.NArg() > 0 {
		*srcPath = fs.Arg(0)
	}
	if *srcPath == "" {
		log.Fatal("[ADD] Укажите путь к сессиям через -src <путь> (JSON, ZIP, папка или файл со строками Telethon)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := loadOrInitConfig(*cfgPath, true)
	if err != nil {
		log.Fatalf("[ADD] Ошибка конфига: %v", err)
	}

	sessions, err := tgsession.LoadFromPath(ctx, *srcPath)
	if err != nil {
		log.Fatalf("[ADD] Ошибка чтения сессий из %s: %v", *srcPath, err)
	}

	targetDir := cfg.SessionsDir
	roleTag := "server"
	if strings.EqualFold(*role, "client") {
		targetDir = cfg.ClientSessionsDir
		roleTag = "client"
	}
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		log.Fatalf("[ADD] mkdir %s: %v", targetDir, err)
	}

	saved := 0
	for i := range sessions {
		acc := sessions[i]
		acc.Role = roleTag
		if acc.APIID == 0 && cfg.APIID != 0 {
			acc.APIID = cfg.APIID
		}
		if acc.APIHash == "" && cfg.APIHash != "" {
			acc.APIHash = cfg.APIHash
		}

		if *verify {
			if err := enrichAndConfigureAccount(ctx, &acc); err != nil {
				log.Printf("  [%d/%d] ❌ Пропуск нерабочей сессии %s: %v", i+1, len(sessions), acc.Name, err)
				continue
			}
		}

		fname := fmt.Sprintf("%s_%02d.json", roleTag, i+1)
		if acc.UserID != 0 {
			fname = fmt.Sprintf("%s_%d_dc%d.json", roleTag, acc.UserID, acc.DCID)
		}
		dst := filepath.Join(targetDir, fname)
		if err := tgsession.SaveAccountFile(dst, &acc); err != nil {
			log.Printf("  [%d/%d] ❌ Ошибка записи %s: %v", i+1, len(sessions), dst, err)
			continue
		}
		saved++
		fmt.Printf("  [%d/%d] ✅ Импортирован (%s): user_id=%d | DC%d | @%s -> %s\n",
			i+1, len(sessions), roleTag, acc.UserID, acc.DCID, acc.Username, dst)
	}

	fmt.Printf("\nГотово! Успешно добавлено %d/%d (%s) сессий в %s\n", saved, len(sessions), roleTag, targetDir)
}

func enrichAndConfigureAccount(ctx context.Context, acc *tgsession.AccountSession) error {
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	apiID, apiHash := acc.APIID, acc.APIHash
	if apiID == 0 || apiHash == "" {
		apiID = telegram.TestAppID
		apiHash = telegram.TestAppHash
	}
	st := tgsession.NewStorage(acc, false)
	cl := telegram.NewClient(apiID, apiHash, telegram.Options{
		SessionStorage: st,
		NoUpdates:      true,
	})
	err := cl.Run(cctx, func(ctx context.Context) error {
		self, err := cl.Self(ctx)
		if err != nil {
			return err
		}
		dc := acc.DCID
		if near, err := cl.API().HelpGetNearestDC(ctx); err == nil && near.ThisDC > 0 {
			dc = near.ThisDC
		}
		_ = tgtransport.ConfigureCallPrivacy(ctx, cl.API())
		return st.UpdateMeta(func(a *tgsession.AccountSession) {
			a.UserID = self.ID
			a.AccessHash = self.AccessHash
			a.Username = self.Username
			if self.Phone != "" {
				a.Phone = self.Phone
			}
			if dc > 0 {
				a.DCID = dc
			}
		})
	})
	if err != nil {
		return err
	}
	*acc = st.Account()
	return nil
}

func cmdExportBundle(args []string) {
	fs := flag.NewFlagSet("export-bundle", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	clientDir := fs.String("client-sessions", "", "Опциональная папка/ZIP/JSON клиентских сессий для вшивания в бандл")
	outPath := fs.String("out", "client-bundle.json", "Выходной файл (.json или .zip)")
	proxiesCSV := fs.String("proxies", "", "Список MTProto прокси через запятую (по умолчанию из server.json)")
	_ = fs.Parse(args)

	ctx := context.Background()
	cfg, err := loadOrInitConfig(*cfgPath, false)
	if err != nil {
		log.Fatalf("[EXPORT] Ошибка чтения %s: %v", *cfgPath, err)
	}

	serverSessions := loadAllServerSessions(ctx, cfg)
	var peers []tgsession.ServerPeer
	for _, s := range serverSessions {
		if s.UserID == 0 && s.Username == "" {
			log.Printf("[EXPORT] ⚠️ Серверная сессия %s не содержит user_id/username (прогоните через tgcall-auth -check)", s.Name)
			continue
		}
		peers = append(peers, tgsession.ServerPeer{
			Name:     s.Name,
			UserID:   s.UserID,
			Username: s.Username,
			Phone:    s.Phone,
			DCID:     s.DCID,
		})
	}

	cSrc := *clientDir
	if cSrc == "" {
		cSrc = cfg.ClientSessionsDir
	}
	var clientSessions []tgsession.AccountSession
	if cSrc != "" {
		if list, err := tgsession.LoadFromPath(ctx, cSrc); err == nil {
			clientSessions = list
		}
	}

	proxies := cfg.DefaultProxies
	if strings.TrimSpace(*proxiesCSV) != "" {
		proxies = nil
		for _, p := range strings.Split(*proxiesCSV, ",") {
			if strings.TrimSpace(p) != "" {
				proxies = append(proxies, strings.TrimSpace(p))
			}
		}
	}

	bundle := &tgsession.ClientBundle{
		Version:        1,
		PSK:            cfg.PSK,
		APIID:          cfg.APIID,
		APIHash:        cfg.APIHash,
		Proxies:        proxies,
		ServerPeers:    peers,
		ClientSessions: clientSessions,
		Tuning:         cfg.Tuning,
	}

	if strings.HasSuffix(strings.ToLower(*outPath), ".zip") {
		zipBytes, err := tgsession.ExportClientBundleZip(bundle)
		if err != nil {
			log.Fatalf("[EXPORT] Ошибка сборки ZIP: %v", err)
		}
		if err := os.WriteFile(*outPath, zipBytes, 0600); err != nil {
			log.Fatalf("[EXPORT] Ошибка записи %s: %v", *outPath, err)
		}
	} else {
		raw, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			log.Fatalf("[EXPORT] Ошибка JSON: %v", err)
		}
		if err := os.WriteFile(*outPath, append(raw, '\n'), 0600); err != nil {
			log.Fatalf("[EXPORT] Ошибка записи %s: %v", *outPath, err)
		}
	}

	fmt.Printf("✅ Клиентский бандл экспортирован: %s\n", *outPath)
	fmt.Printf("   Серверных пиров:   %d\n", len(peers))
	fmt.Printf("   Клиентских сессий: %d\n", len(clientSessions))
	fmt.Printf("   MTProto прокси:    %d\n", len(proxies))
}

func cmdListSessions(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Путь к server.json")
	_ = fs.Parse(args)

	ctx := context.Background()
	cfg, err := loadOrInitConfig(*cfgPath, false)
	if err != nil {
		log.Fatalf("[LIST] Ошибка чтения %s: %v", *cfgPath, err)
	}
	srv := loadAllServerSessions(ctx, cfg)
	fmt.Printf("Серверные аккаунты (%d):\n", len(srv))
	for i, s := range srv {
		fmt.Printf("  %d) user_id=%d | DC%d | @%s | name=%s\n", i+1, s.UserID, s.DCID, s.Username, s.Name)
	}
	if list, err := tgsession.LoadFromPath(ctx, cfg.ClientSessionsDir); err == nil && len(list) > 0 {
		fmt.Printf("\nКлиентские аккаунты в %s (%d):\n", cfg.ClientSessionsDir, len(list))
		for i, s := range list {
			fmt.Printf("  %d) user_id=%d | DC%d | @%s | name=%s\n", i+1, s.UserID, s.DCID, s.Username, s.Name)
		}
	}
}
