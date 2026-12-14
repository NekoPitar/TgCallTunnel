package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/dcs"

	"tgcalltunnel/pkg/mtproxy"
	"tgcalltunnel/pkg/pool"
	"tgcalltunnel/pkg/tgauth"
	"tgcalltunnel/pkg/tgsession"
	"tgcalltunnel/pkg/tgtransport"
	"tgcalltunnel/pkg/tun2socks"
)

// RuntimeConfig is the JSON configuration written by the Android app (or CLI) for cmd/client.
type RuntimeConfig struct {
	Mode             string                     `json:"mode"` // "tunfd", "socks", or "both"
	TunFdSock        string                     `json:"tun_fd_sock,omitempty"`
	TunMTU           int                        `json:"tun_mtu,omitempty"`
	LocalSocks       string                     `json:"local_socks,omitempty"`
	SocksUser        string                     `json:"socks_user,omitempty"`
	SocksPass        string                     `json:"socks_pass,omitempty"`
	EnableSocksInVpn bool                       `json:"enable_socks_in_vpn,omitempty"`
	Bundle           tgsession.ClientBundle     `json:"bundle"`
	ExtraSessions    []tgsession.AccountSession `json:"extra_sessions,omitempty"`
}

type liveStatsPayload struct {
	Connected   bool                      `json:"connected"`
	CallMode    string                    `json:"call_mode,omitempty"`
	RxBps       int64                     `json:"rx_bps"`
	TxBps       int64                     `json:"tx_bps"`
	BytesRx     int64                     `json:"bytes_rx"`
	BytesTx     int64                     `json:"bytes_tx"`
	PingMs      int64                     `json:"ping_ms"`
	ActiveProxy string                    `json:"active_proxy"`
	Active      int                       `json:"active"`
	Standby     int                       `json:"standby"`
	Cooldown    int                       `json:"cooldown"`
	Dead        int                       `json:"dead"`
	Total       int                       `json:"total"`
	Pairs       []pool.PairStatusSnapshot `json:"pairs,omitempty"`
}

func emitEvent(kind string, payload interface{}) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	fmt.Printf("EVENT|%s|%s\n", kind, string(b))
}

func main() {
	log.SetFlags(log.Ltime)

	var (
		// Interactive Telegram login & session check flags (built right into libtgcallclient.so!)
		authInteractive = flag.Bool("auth-interactive", false, "Интерактивный вход в Telegram-аккаунт (через MTProxy) с событиями AUTH_EVENT|...")
		checkSessions   = flag.Bool("check-sessions", false, "Проверить список Telegram-сессий (через MTProxy) и вывести EVENT|SESSION_CHECK|...")
		importSessionIn = flag.String("import-session", "", "Сконвертировать Telethon StringSession ('1...') в JSON AccountSession и вывести EVENT|IMPORTED_SESSION|...")
		authAPIID       = flag.Int("api-id", 0, "Telegram API ID")
		authAPIHash     = flag.String("api-hash", "", "Telegram API Hash")
		authPhone       = flag.String("phone", "", "Номер телефона (+...)")
		authRole        = flag.String("role", "client", "Роль аккаунта: client или server")
		authUsername    = flag.String("set-username", "", "Опциональный @username")
		authAutoUname   = flag.Bool("auto-username", false, "Автоматически сгенерировать @username, если пуст")
		authOut         = flag.String("out", "", "Опциональный путь сохранения файла сессии")

		// VPN / Tunnel / Proxy checker flags
		configPath   = flag.String("config", "", "Путь к runtime_config.json (используется Android-приложением)")
		bundlePath   = flag.String("bundle", "", "Путь к client-bundle.json или client-bundle.zip")
		sessionsPath = flag.String("sessions", "", "Путь к JSON/ZIP/папке с клиентскими сессиями")
		proxyArg     = flag.String("proxy", "", "Ссылки MTProto-прокси (через запятую или перенос строки)")
		proxiesFile  = flag.String("proxies-file", "", "Файл со списком ссылок MTProto-прокси")
		checkProxies = flag.Bool("check-proxies", false, "Проверить список MTProto-прокси и выйти")
		syncContacts = flag.Bool("sync-contacts", false, "Добавить все серверные и клиентские аккаунты друг другу в контакты через активный MTProxy")
		modeFlag     = flag.String("mode", "", "Режим работы: socks | tunfd | both")
		socksFlag    = flag.String("socks", "127.0.0.1:1080", "Адрес локального SOCKS5-сервера")
		tunSockFlag  = flag.String("tun-fd-sock", "", "Имя abstract Unix-сокета (@...) для приёма TUN fd от Android")
		tunMTUFlag   = flag.Int("mtu", 1500, "MTU TUN-интерфейса")
	)
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case s := <-sigCh:
			log.Printf("[КЛИЕНТ] Получен сигнал %v — завершение...", s)
			cancel()
		case <-ctx.Done():
			return
		}
		select {
		case <-sigCh:
			os.Exit(1)
		case <-time.After(8 * time.Second):
			os.Exit(0)
		}
	}()

	// Mode 1: Built-in interactive Telegram login (supports Fake-TLS MTProxy under whitelist!)
	if *authInteractive {
		err := tgauth.RunInteractiveAuth(ctx, tgauth.InteractiveOptions{
			APIID:            *authAPIID,
			APIHash:          *authAPIHash,
			Phone:            *authPhone,
			Role:             *authRole,
			ProxyLink:        *proxyArg,
			SetUsername:      *authUsername,
			AutoUsername:     *authAutoUname,
			ConfigurePrivacy: true,
			OutFile:          *authOut,
			Stdin:            os.Stdin,
			Stdout:           os.Stdout,
		})
		if err != nil {
			os.Exit(1)
		}
		return
	}

	// Mode 2: Convert Telethon StringSession(s) -> AccountSession JSON (usable offline/under whitelist on Android!)
	if strings.TrimSpace(*importSessionIn) != "" {
		raw, err := os.ReadFile(*importSessionIn)
		if err != nil {
			raw = []byte(*importSessionIn)
		}
		list, err := tgsession.ParseSessionBytes(ctx, raw, "imported")
		if err != nil {
			log.Fatalf("[IMPORT] %v", err)
		}
		var resolver dcs.Resolver
		if strings.TrimSpace(*proxyArg) != "" {
			if pcfg, perr := mtproxy.ParseLink(*proxyArg); perr == nil {
				resolver, _ = pcfg.Resolver(nil)
			}
		}
		for i := range list {
			if *authAPIID != 0 {
				list[i].APIID = *authAPIID
			}
			if *authAPIHash != "" {
				list[i].APIHash = *authAPIHash
			}
			// Enrich online via MTProxy if reachable; keep imported session even if offline
			chk := tgauth.CheckAccountSession(ctx, list[i], *authAPIID, *authAPIHash, resolver, true)
			if chk.OK {
				list[i] = chk.Session
			}
			emitEvent("IMPORTED_SESSION", list[i])
		}
		return
	}

	// Mode 3: Online verification of saved client sessions (via active Fake-TLS MTProxy!)
	if *checkSessions {
		if *sessionsPath == "" {
			log.Fatal("[CHECK] Укажите -sessions <путь к JSON/ZIP>")
		}
		list, err := tgsession.LoadFromPath(ctx, *sessionsPath)
		if err != nil {
			log.Fatalf("[CHECK] Ошибка загрузки сессий: %v", err)
		}
		var resolver dcs.Resolver
		if strings.TrimSpace(*proxyArg) != "" {
			pcfg, perr := mtproxy.ParseLink(*proxyArg)
			if perr != nil {
				log.Fatalf("[CHECK] Некорректный прокси: %v", perr)
			}
			resolver, err = pcfg.Resolver(nil)
			if err != nil {
				log.Fatalf("[CHECK] MTProxy init: %v", err)
			}
		}
		for i, acc := range list {
			res := tgauth.CheckAccountSession(ctx, acc, *authAPIID, *authAPIHash, resolver, true)
			res.Index = i
			emitEvent("SESSION_CHECK", res)
			if res.OK {
				log.Printf("[CHECK] ✅ user_id=%d | DC%d | @%s — OK", res.Session.UserID, res.Session.DCID, res.Session.Username)
			} else {
				log.Printf("[CHECK] ❌ %s — %s (%s)", acc.Name, res.Status, res.Error)
			}
		}
		return
	}

	// Stdin control channel for normal VPN/SOCKS tunnel mode ("STOP")
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			cmd := strings.TrimSpace(scanner.Text())
			switch cmd {
			case "STOP", "QUIT":
				log.Println("[КЛИЕНТ] Получена команда STOP от Android — закрываем звонки...")
				cancel()
				return
			}
		}
	}()

	// Mode 4: Standalone MTProxy checker (invoked by Android "Проверить прокси" button or CLI)
	if *checkProxies {
		runProxyCheckMode(ctx, *proxyArg, *proxiesFile)
		return
	}

	// Mode 4b: Mutual contacts sync for all client accounts -> server peers + other client accounts (over active MTProxy!)
	if *syncContacts {
		rtCfg, err := buildRuntimeConfig(ctx, *configPath, *bundlePath, *sessionsPath, *proxyArg, *proxiesFile, *modeFlag, *socksFlag, *tunSockFlag, *tunMTUFlag)
		if err != nil {
			log.Fatalf("[CONTACTS] Ошибка конфигурации: %v", err)
		}
		runSyncContactsMode(ctx, rtCfg, *authAPIID, *authAPIHash)
		return
	}

	// Mode 5: Full VPN (TUN fd) / SOCKS5 Tunnel
	rtCfg, err := buildRuntimeConfig(ctx, *configPath, *bundlePath, *sessionsPath, *proxyArg, *proxiesFile, *modeFlag, *socksFlag, *tunSockFlag, *tunMTUFlag)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Ошибка конфигурации: %v", err)
	}

	allClients := append([]tgsession.AccountSession{}, rtCfg.Bundle.ClientSessions...)
	allClients = append(allClients, rtCfg.ExtraSessions...)
	if len(allClients) == 0 {
		log.Fatal("[КЛИЕНТ] Нет ни одной клиентской Telegram-сессии! Войдите в аккаунт во вкладке «Аккаунты».")
	}
	if len(rtCfg.Bundle.ServerPeers) == 0 {
		log.Fatal("[КЛИЕНТ] Список серверных аккаунтов пуст! Настройте сервер и войдите в серверный аккаунт во вкладке «Серверы».")
	}
	if rtCfg.Bundle.PSK == "" {
		log.Fatal("[КЛИЕНТ] Не задан PSK-ключ сервера! Синхронизируйте сервер во вкладке «Серверы».")
	}

	var parsedProxies []mtproxy.ProxyConfig
	if len(rtCfg.Bundle.Proxies) > 0 {
		list, errs := mtproxy.ParseMany(strings.Join(rtCfg.Bundle.Proxies, "\n"))
		for _, e := range errs {
			log.Printf("[PROXY] Пропуск некорректной ссылки: %v", e)
		}
		parsedProxies = list
	}
	if len(parsedProxies) == 0 {
		log.Println("[PROXY] ⚠️ Ссылки MTProto-прокси не заданы — используется прямое подключение к DC Telegram")
	} else {
		log.Printf("[PROXY] Загружено MTProto-прокси: %d (основной: %s)", len(parsedProxies), parsedProxies[0].Addr())
	}

	proxyMgr := mtproxy.NewManager(parsedProxies, func(active mtproxy.ProxyConfig, reason string) {
		log.Printf("[PROXY] 🔄 Переключение прокси -> %s [%s] (%s)", active.Addr(), active.ModeLabel(), reason)
	})

	// Resolve and cache proxy IP(s) BEFORE Android VpnService raises TUN!
	if len(parsedProxies) > 0 {
		mtproxy.WarmupDNSCache(ctx, parsedProxies)
		primaryRes := mtproxy.Probe(ctx, parsedProxies[0], 15*time.Second)
		emitEvent("PROXY_RESULT", primaryRes)
		if primaryRes.OK {
			log.Printf("[PROXY] ✅ Основной прокси %s [%s] — RTT %d мс (DC%d)",
				parsedProxies[0].Addr(), parsedProxies[0].ModeLabel(), primaryRes.RTTMillis, primaryRes.ThisDC)
		} else if len(parsedProxies) > 1 {
			log.Printf("[PROXY] ⚠️ Основной прокси %s недоступен (%s), ищем рабочий резервный...", parsedProxies[0].Addr(), primaryRes.Error)
			results := proxyMgr.ProbeAndSelectBest(ctx, 12*time.Second)
			for _, r := range results {
				emitEvent("PROXY_RESULT", r)
			}
		} else {
			log.Printf("[PROXY] ⚠️ Прокси %s не ответил на быстрый пинг (%s) — продолжаем попытку...", parsedProxies[0].Addr(), primaryRes.Error)
		}
	}

	pm, err := pool.NewPoolManager(ctx, pool.ClientPoolOptions{
		PSK:      rtCfg.Bundle.PSK,
		APIID:    rtCfg.Bundle.APIID,
		APIHash:  rtCfg.Bundle.APIHash,
		Clients:  allClients,
		Servers:  rtCfg.Bundle.ServerPeers,
		Tuning:   rtCfg.Bundle.Tuning,
		ProxyMgr: proxyMgr,
	})
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Ошибка инициализации PoolManager: %v", err)
	}
	defer pm.Close()

	mode := strings.ToLower(strings.TrimSpace(rtCfg.Mode))
	if mode == "" {
		if rtCfg.TunFdSock != "" {
			mode = "tunfd"
		} else {
			mode = "socks"
		}
	}

	var tunBridge *tun2socks.Bridge
	var wg sync.WaitGroup

	if mode == "tunfd" || mode == "both" {
		if rtCfg.TunFdSock == "" {
			log.Fatal("[TUN] В режиме tunfd необходимо указать -tun-fd-sock (@имя_сокета)")
		}
		tunReadyErrCh := make(chan error, 1)
		go func() {
			var tunFile *os.File
			var rerr error
			for attempt := 1; attempt <= 20 && ctx.Err() == nil; attempt++ {
				tunFile, rerr = tun2socks.RecvTunFD(rtCfg.TunFdSock)
				if rerr == nil {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
			if rerr != nil {
				tunReadyErrCh <- rerr
				return
			}
			log.Printf("[TUN] Получен TUN fd=%d от Android VpnService, запуск gVisor L4 netstack (MTU=%d)...", tunFile.Fd(), rtCfg.TunMTU)
			br, berr := tun2socks.StartTUN(ctx, tun2socks.TunConfig{
				TunFile: tunFile,
				MTU:     rtCfg.TunMTU,
				Engine:  pm.Engine(),
			})
			if berr != nil {
				_ = tunFile.Close()
				tunReadyErrCh <- berr
				return
			}
			tunBridge = br
			tunReadyErrCh <- nil
		}()

		time.Sleep(40 * time.Millisecond)
		emitEvent("TUN_READY", map[string]interface{}{
			"ip":     "10.255.0.2",
			"prefix": 32,
			"dns":    []string{"1.1.1.1", "8.8.8.8"},
			"mtu":    rtCfg.TunMTU,
		})

		select {
		case terr := <-tunReadyErrCh:
			if terr != nil {
				log.Fatalf("[TUN] Ошибка запуска TUN-моста: %v", terr)
			}
			log.Println("[TUN] ✅ Userspace TCP/IP стек подключён к VpnService")
		case <-ctx.Done():
			return
		}
		defer func() {
			if tunBridge != nil {
				_ = tunBridge.Close()
			}
		}()
	}

	if mode == "socks" || mode == "both" || rtCfg.EnableSocksInVpn {
		socksAddr := rtCfg.LocalSocks
		if socksAddr == "" {
			socksAddr = "127.0.0.1:1080"
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[SOCKS5] Локальный прокси запущен на %s", socksAddr)
			if err := tun2socks.RunSOCKS5(ctx, tun2socks.SOCKS5Config{
				ListenAddr: socksAddr,
				Username:   rtCfg.SocksUser,
				Password:   rtCfg.SocksPass,
				Engine:     pm.Engine(),
			}); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("[SOCKS5] Остановлен: %v", err)
			}
		}()
	}

	log.Printf("[POOL] Запуск фермы аккаунтов: клиентских=%d, серверных=%d, активных пар=%d, режим=%s, inflight=%d, chunk=%dБ, pps=%.0f",
		len(allClients), len(rtCfg.Bundle.ServerPeers), rtCfg.Bundle.Tuning.ActivePairs,
		rtCfg.Bundle.Tuning.CallMode, rtCfg.Bundle.Tuning.MaxInflight,
		rtCfg.Bundle.Tuning.MaxChunkBytes, rtCfg.Bundle.Tuning.MaxPPS)
	pm.Start()

	wg.Add(1)
	go func() {
		defer wg.Done()
		runTelemetryLoop(ctx, pm)
	}()

	if len(parsedProxies) > 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(45 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					snap := pm.Snapshot()
					if snap.Active == 0 {
						proxyMgr.ProbeAndSelectBest(ctx, 10*time.Second)
					}
				}
			}
		}()
	}

	<-ctx.Done()
	log.Println("[КЛИЕНТ] Завершение работы...")
	_ = pm.Close()
	wg.Wait()
	log.Println("[КЛИЕНТ] Остановлен")
}

func runTelemetryLoop(ctx context.Context, pm *pool.PoolManager) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var prevRx, prevTx int64
	prevTime := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			snap := pm.Snapshot()
			dt := now.Sub(prevTime).Seconds()
			if dt <= 0 {
				dt = 1
			}
			rxRate := int64(float64(snap.BytesRx-prevRx) / dt)
			txRate := int64(float64(snap.BytesTx-prevTx) / dt)
			if rxRate < 0 {
				rxRate = 0
			}
			if txRate < 0 {
				txRate = 0
			}
			prevRx = snap.BytesRx
			prevTx = snap.BytesTx
			prevTime = now

			ping := snap.TunnelRTTMs
			if ping == 0 {
				ping = snap.ProxyRTTMs
			}

			emitEvent("STATS", liveStatsPayload{
				Connected:   snap.Active > 0,
				CallMode:    snap.CallMode,
				RxBps:       rxRate,
				TxBps:       txRate,
				BytesRx:     snap.BytesRx,
				BytesTx:     snap.BytesTx,
				PingMs:      ping,
				ActiveProxy: snap.ActiveProxy,
				Active:      snap.Active,
				Standby:     snap.Standby,
				Cooldown:    snap.Cooldown,
				Dead:        snap.Dead,
				Total:       snap.Total,
				Pairs:       snap.Pairs,
			})
		}
	}
}

func runProxyCheckMode(ctx context.Context, proxyArg, proxiesFile string) {
	rawText := proxyArg
	if proxiesFile != "" {
		b, err := os.ReadFile(proxiesFile)
		if err != nil {
			log.Fatalf("[CHECK] Ошибка чтения %s: %v", proxiesFile, err)
		}
		rawText += "\n" + string(b)
	}
	configs, errs := mtproxy.ParseMany(rawText)
	for _, e := range errs {
		log.Printf("[CHECK] Некорректная ссылка: %v", e)
	}
	if len(configs) == 0 {
		log.Fatal("[CHECK] Не найдено ни одной валидной ссылки MTProto-прокси")
	}

	var wg sync.WaitGroup
	for _, cfg := range configs {
		wg.Add(1)
		go func(c mtproxy.ProxyConfig) {
			defer wg.Done()
			res := mtproxy.Probe(ctx, c, 14*time.Second)
			emitEvent("PROXY_RESULT", res)
			if res.OK {
				log.Printf("[CHECK] ✅ %s [%s] -> %d мс (DC%d)", c.Addr(), c.ModeLabel(), res.RTTMillis, res.ThisDC)
			} else {
				log.Printf("[CHECK] ❌ %s -> %s", c.Addr(), res.Error)
			}
		}(cfg)
	}
	wg.Wait()
}

func buildRuntimeConfig(
	ctx context.Context,
	configPath, bundlePath, sessionsPath, proxyArg, proxiesFile, modeFlag, socksFlag, tunSockFlag string,
	mtuFlag int,
) (*RuntimeConfig, error) {
	var rt RuntimeConfig
	rt.TunMTU = 1500
	rt.Bundle.Tuning = tgsession.DefaultTuning()

	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &rt); err != nil {
			return nil, fmt.Errorf("parse runtime config: %w", err)
		}
	}

	if bundlePath != "" {
		raw, err := os.ReadFile(bundlePath)
		if err != nil {
			return nil, err
		}
		b, err := tgsession.ParseClientBundleBytes(ctx, raw)
		if err != nil {
			return nil, err
		}
		rt.Bundle = *b
	}

	if sessionsPath != "" {
		extra, err := tgsession.LoadFromPath(ctx, sessionsPath)
		if err != nil {
			return nil, err
		}
		rt.ExtraSessions = append(rt.ExtraSessions, extra...)
	}

	if proxiesFile != "" {
		if b, err := os.ReadFile(proxiesFile); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.TrimSpace(line) != "" {
					rt.Bundle.Proxies = append(rt.Bundle.Proxies, strings.TrimSpace(line))
				}
			}
		}
	}
	if proxyArg != "" {
		for _, part := range strings.FieldsFunc(proxyArg, func(r rune) bool { return r == ',' || r == '\n' }) {
			if strings.TrimSpace(part) != "" {
				rt.Bundle.Proxies = append(rt.Bundle.Proxies, strings.TrimSpace(part))
			}
		}
	}

	if modeFlag != "" {
		rt.Mode = modeFlag
	}
	if socksFlag != "" && rt.LocalSocks == "" {
		rt.LocalSocks = socksFlag
	}
	if tunSockFlag != "" {
		rt.TunFdSock = tunSockFlag
	}
	if mtuFlag > 0 && rt.TunMTU <= 0 {
		rt.TunMTU = mtuFlag
	}
	rt.Bundle.Tuning.Normalize()
	return &rt, nil
}

func runSyncContactsMode(ctx context.Context, rtCfg *RuntimeConfig, fallbackAPIID int, fallbackAPIHash string) {
	allClients := append([]tgsession.AccountSession{}, rtCfg.Bundle.ClientSessions...)
	allClients = append(allClients, rtCfg.ExtraSessions...)
	if len(allClients) == 0 {
		log.Fatal("[CONTACTS] Нет клиентских аккаунтов для синхронизации контактов")
	}

	var parsedProxies []mtproxy.ProxyConfig
	if len(rtCfg.Bundle.Proxies) > 0 {
		list, _ := mtproxy.ParseMany(strings.Join(rtCfg.Bundle.Proxies, "\n"))
		parsedProxies = list
	}
	var resolver dcs.Resolver
	if len(parsedProxies) > 0 {
		mtproxy.WarmupDNSCache(ctx, parsedProxies)
		mgr := mtproxy.NewManager(parsedProxies, nil)
		resolver = mgr.DynamicResolver(nil)
		log.Printf("[CONTACTS] Синхронизация контактов через MTProxy %s...", parsedProxies[0].Addr())
	} else {
		log.Println("[CONTACTS] Синхронизация контактов напрямую...")
	}

	// Build unified target peer list: all server peers + all client accounts
	var allTargets []tgsession.ServerPeer
	seen := make(map[string]bool)
	addTarget := func(p tgsession.ServerPeer) {
		if p.UserID == 0 && strings.TrimSpace(p.Username) == "" && strings.TrimSpace(p.Phone) == "" {
			return
		}
		key := fmt.Sprintf("u:%s|p:%s", strings.ToLower(strings.TrimPrefix(p.Username, "@")), strings.TrimPrefix(p.Phone, "+"))
		if p.UserID != 0 {
			key = fmt.Sprintf("id:%d", p.UserID)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		allTargets = append(allTargets, p)
	}
	for _, sp := range rtCfg.Bundle.ServerPeers {
		addTarget(sp)
	}
	for _, cs := range allClients {
		addTarget(tgsession.ServerPeer{
			Name:     cs.Name,
			UserID:   cs.UserID,
			Username: cs.Username,
			Phone:    cs.Phone,
			DCID:     cs.DCID,
		})
	}

	totalAdded := 0
	totalAlready := 0
	totalErrors := 0

	for _, acc := range allClients {
		if ctx.Err() != nil {
			break
		}
		apiID := acc.APIID
		if apiID == 0 {
			apiID = rtCfg.Bundle.APIID
		}
		if apiID == 0 {
			apiID = fallbackAPIID
		}
		apiHash := acc.APIHash
		if apiHash == "" {
			apiHash = rtCfg.Bundle.APIHash
		}
		if apiHash == "" {
			apiHash = fallbackAPIHash
		}
		if apiID == 0 || apiHash == "" {
			apiID = telegram.TestAppID
			apiHash = telegram.TestAppHash
		}

		accCopy := acc
		st := tgsession.NewStorage(&accCopy, false)
		cl := telegram.NewClient(apiID, apiHash, telegram.Options{
			SessionStorage:   st,
			Resolver:         resolver,
			NoUpdates:        true,
			DialTimeout:      20 * time.Second,
			MigrationTimeout: 25 * time.Second,
			MaxRetries:       2,
		})

		runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		err := cl.Run(runCtx, func(rctx context.Context) error {
			self, serr := cl.Self(rctx)
			if serr != nil {
				return serr
			}
			_ = tgtransport.ConfigureCallPrivacy(rctx, cl.API())
			selfLabel := fmt.Sprintf("user_%d", self.ID)
			if self.Username != "" {
				selfLabel = "@" + self.Username
			}

			for i, target := range allTargets {
				if target.UserID != 0 && target.UserID == self.ID {
					continue
				}
				if i > 0 {
					select {
					case <-rctx.Done():
						return rctx.Err()
					case <-time.After(850 * time.Millisecond):
					}
				}
				res := tgtransport.EnsurePeerContact(rctx, cl.API(), self.ID, target, false)
				emitEvent("CONTACT_SYNC", res)
				if res.Error != "" {
					totalErrors++
					log.Printf("[CONTACTS] ⚠️ %s -> %s: %s", selfLabel, res.TargetLabel, res.Error)
				} else if res.Added {
					totalAdded++
					log.Printf("[CONTACTS] ✅ %s добавил в контакты %s (mutual=%v)", selfLabel, res.TargetLabel, res.Mutual)
				} else if res.AlreadyContact {
					totalAlready++
					log.Printf("[CONTACTS] ✓ %s: %s уже в контактах (mutual=%v)", selfLabel, res.TargetLabel, res.Mutual)
				}
			}
			return nil
		})
		cancel()
		if err != nil {
			totalErrors++
			log.Printf("[CONTACTS] ❌ Аккаунт %s (user_id=%d): %v", acc.Name, acc.UserID, err)
		}
	}

	emitEvent("CONTACT_SYNC_DONE", map[string]int{
		"added":   totalAdded,
		"already": totalAlready,
		"errors":  totalErrors,
	})
	log.Printf("[CONTACTS] Завершено: добавлено=%d, уже в контактах=%d, ошибок=%d", totalAdded, totalAlready, totalErrors)
}

