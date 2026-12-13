package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/tg"

	"tgcalltunnel/pkg/mtproxy"
	"tgcalltunnel/pkg/tgauth"
	"tgcalltunnel/pkg/tgsession"
	"tgcalltunnel/pkg/tgtransport"
)

type consoleAuthenticator struct {
	phone    string
	password string
	reader   *bufio.Reader
}

func (a *consoleAuthenticator) Phone(_ context.Context) (string, error) {
	if a.phone != "" {
		return a.phone, nil
	}
	fmt.Print("Введите номер телефона (в формате +79991234567): ")
	line, err := a.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	a.phone = strings.TrimSpace(line)
	return a.phone, nil
}

func (a *consoleAuthenticator) Password(_ context.Context) (string, error) {
	if a.password != "" {
		return a.password, nil
	}
	fmt.Print("Введите облачный пароль 2FA: ")
	line, err := a.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *consoleAuthenticator) Code(_ context.Context, sentCode *tg.AuthSentCode) (string, error) {
	fmt.Printf("Код отправлен (тип: %T). Введите код подтверждения из Telegram/SMS: ", sentCode.Type)
	line, err := a.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *consoleAuthenticator) AcceptTermsOfService(_ context.Context, tos tg.HelpTermsOfService) error {
	return &auth.SignUpRequired{TermsOfService: tos}
}

func (a *consoleAuthenticator) SignUp(_ context.Context) (auth.UserInfo, error) {
	return auth.UserInfo{}, errors.New("регистрация нового аккаунта через CLI отключена — используйте существующий аккаунт")
}

func main() {
	log.SetFlags(log.Ltime)

	var (
		jsonInteractive  = flag.Bool("json-interactive", false, "Машиночитаемый интерактивный режим (AUTH_EVENT|... в stdout, CODE|... и PASSWORD|... в stdin)")
		cfgPath          = flag.String("config", "", "Опциональный путь к server.json (для автоопределения папки сохранения сессий)")
		apiID            = flag.Int("api-id", 0, "Telegram API ID (my.telegram.org)")
		apiHash          = flag.String("api-hash", "", "Telegram API Hash (my.telegram.org)")
		phone            = flag.String("phone", "", "Номер телефона для интерактивного входа (+...)")
		password2FA      = flag.String("2fa", "", "Облачный пароль 2FA (опционально, иначе спросит в консоли)")
		outPath          = flag.String("out", "", "Путь сохранения файла сессии (.json)")
		outDir           = flag.String("out-dir", "", "Папка автосохранения сессии (<role>_<uid>_dc<dc>.json)")
		checkPath        = flag.String("check", "", "Путь к .json/.zip/папке сессий для проверки статуса, user_id и dc_id")
		importStr        = flag.String("import", "", "Импорт Telethon StringSession ('1...') или пути к raw JSON сессии")
		importDC         = flag.Int("dc", 0, "DC ID (1..5) при импорте сырого -auth-key")
		importAuthKey    = flag.String("auth-key", "", "Сырой 256-байтный auth_key (hex 512 символов или base64)")
		proxyLink        = flag.String("proxy", "", "Опциональная ссылка MTProto-прокси (tg://proxy?... или https://telegram.dog/proxy?...)")
		role             = flag.String("role", "", "Метка роли аккаунта: client или server")
		name             = flag.String("name", "", "Опциональное имя аккаунта")
		setUsername      = flag.String("set-username", "", "Установить @username на аккаунте (рекомендуется для серверных аккаунтов)")
		autoUsername     = flag.Bool("auto-username", false, "Автоматически сгенерировать @username, если у серверного аккаунта его нет")
		configurePrivacy = flag.Bool("configure-privacy", true, "Автоматически выставить privacyKeyPhoneCall=Everybody и privacyKeyPhoneP2P=Nobody")
	)
	flag.Parse()

	if *outPath == "" && *outDir == "" && strings.TrimSpace(*cfgPath) != "" {
		if strings.EqualFold(*role, "client") {
			*outDir = "/etc/tgcalltunnel/client_sessions"
		} else {
			*outDir = "/etc/tgcalltunnel/sessions"
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Machine-readable interactive mode for Android SSH / local IPC
	if *jsonInteractive {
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
		return
	}

	var resolver dcs.Resolver
	if strings.TrimSpace(*proxyLink) != "" {
		pcfg, err := mtproxy.ParseLink(*proxyLink)
		if err != nil {
			log.Fatalf("[AUTH] Ошибка парсинга -proxy: %v", err)
		}
		resolver, err = pcfg.Resolver(nil)
		if err != nil {
			log.Fatalf("[AUTH] Ошибка инициализации MTProxy: %v", err)
		}
		log.Printf("[AUTH] Используем MTProxy: %s [%s]", pcfg.Addr(), pcfg.ModeLabel())
	}

	// Mode 1: Check batch / single session(s)
	if *checkPath != "" {
		sessions, err := tgsession.LoadFromPath(ctx, *checkPath)
		if err != nil {
			log.Fatalf("[AUTH] Не удалось загрузить сессии из %s: %v", *checkPath, err)
		}
		log.Printf("[AUTH] Загружено сессий для проверки: %d", len(sessions))
		okCount := 0
		for i := range sessions {
			s := &sessions[i]
			if *apiID != 0 {
				s.APIID = *apiID
			}
			if *apiHash != "" {
				s.APIHash = *apiHash
			}
			if err := verifyAndSetupAccount(ctx, s, resolver, *configurePrivacy, *setUsername, s.FilePath()); err != nil {
				kind, wait := tgtransport.ClassifyError(err)
				log.Printf("  [%d/%d] ❌ %s: ОШИБКА (%v, kind=%d, wait=%v)", i+1, len(sessions), s.Name, err, kind, wait)
			} else {
				okCount++
			}
		}
		log.Printf("[AUTH] Итог проверки: %d/%d рабочих сессий", okCount, len(sessions))
		if okCount == 0 {
			os.Exit(1)
		}
		return
	}

	if *outPath == "" {
		log.Fatal("[AUTH] Укажите -out <путь.json> (для логина/импорта) или -check <путь> (для проверки существующих сессий)")
	}

	var acc *tgsession.AccountSession
	var err error

	switch {
	case *importAuthKey != "":
		if *importDC < 1 || *importDC > 5 {
			log.Fatal("[AUTH] При использовании -auth-key обязательно укажите -dc (1..5)")
		}
		acc, err = tgsession.ImportRawAuthKey(ctx, *importDC, *importAuthKey, "")
		if err != nil {
			log.Fatalf("[AUTH] Ошибка импорта auth_key: %v", err)
		}

	case *importStr != "":
		val := strings.TrimSpace(*importStr)
		if info, statErr := os.Stat(val); statErr == nil && !info.IsDir() {
			list, lerr := tgsession.LoadFromPath(ctx, val)
			if lerr != nil {
				log.Fatalf("[AUTH] Ошибка чтения файла импорта %s: %v", val, lerr)
			}
			acc = &list[0]
		} else {
			acc, err = tgsession.ImportTelethonString(ctx, val)
			if err != nil {
				log.Fatalf("[AUTH] Ошибка импорта Telethon StringSession: %v", err)
			}
		}

	default:
		if *apiID == 0 || *apiHash == "" {
			log.Fatal("[AUTH] Для нового входа укажите -api-id и -api-hash (получить на https://my.telegram.org)")
		}
		acc = &tgsession.AccountSession{
			Name:    *name,
			Role:    *role,
			Phone:   *phone,
			APIID:   *apiID,
			APIHash: *apiHash,
		}
		acc.SetFilePath(*outPath)
		if err := interactiveLogin(ctx, acc, *password2FA, resolver, *configurePrivacy, *setUsername, *outPath); err != nil {
			log.Fatalf("[AUTH] Ошибка авторизации: %v", err)
		}
		return
	}

	if *apiID != 0 {
		acc.APIID = *apiID
	}
	if *apiHash != "" {
		acc.APIHash = *apiHash
	}
	if *role != "" {
		acc.Role = *role
	}
	if *name != "" {
		acc.Name = *name
	} else if acc.Name == "" {
		acc.Name = strings.TrimSuffix(filepath.Base(*outPath), filepath.Ext(*outPath))
	}
	acc.SetFilePath(*outPath)

	if err := verifyAndSetupAccount(ctx, acc, resolver, *configurePrivacy, *setUsername, *outPath); err != nil {
		log.Fatalf("[AUTH] Сессия не прошла проверку: %v", err)
	}
}

func interactiveLogin(
	ctx context.Context,
	acc *tgsession.AccountSession,
	pass2FA string,
	resolver dcs.Resolver,
	setPrivacy bool,
	newUsername string,
	savePath string,
) error {
	storage := tgsession.NewStorage(acc, true)
	client := telegram.NewClient(acc.APIID, acc.APIHash, telegram.Options{
		SessionStorage: storage,
		Resolver:       resolver,
		NoUpdates:      true,
		Device: telegram.DeviceConfig{
			DeviceModel:    "Samsung SM-S928B",
			SystemVersion:  "SDK 34",
			AppVersion:     "11.5.0",
			SystemLangCode: "en",
			LangCode:       "en",
		},
	})

	authenticator := &consoleAuthenticator{
		phone:    acc.Phone,
		password: pass2FA,
		reader:   bufio.NewReader(os.Stdin),
	}
	flow := auth.NewFlow(authenticator, auth.SendCodeOptions{})

	return client.Run(ctx, func(ctx context.Context) error {
		status, err := client.Auth().Status(ctx)
		if err != nil {
			return err
		}
		if !status.Authorized {
			if err := client.Auth().IfNecessary(ctx, flow); err != nil {
				return err
			}
		}
		return finalizeAccountSetup(ctx, client, storage, setPrivacy, newUsername, savePath)
	})
}

func verifyAndSetupAccount(
	ctx context.Context,
	acc *tgsession.AccountSession,
	resolver dcs.Resolver,
	setPrivacy bool,
	newUsername string,
	savePath string,
) error {
	cctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	apiID := acc.APIID
	apiHash := acc.APIHash
	if apiID == 0 || apiHash == "" {
		apiID = telegram.TestAppID
		apiHash = telegram.TestAppHash
	}

	storage := tgsession.NewStorage(acc, savePath != "")
	client := telegram.NewClient(apiID, apiHash, telegram.Options{
		SessionStorage: storage,
		Resolver:       resolver,
		NoUpdates:      true,
	})

	return client.Run(cctx, func(ctx context.Context) error {
		return finalizeAccountSetup(ctx, client, storage, setPrivacy, newUsername, savePath)
	})
}

func finalizeAccountSetup(
	ctx context.Context,
	client *telegram.Client,
	storage *tgsession.Storage,
	setPrivacy bool,
	newUsername string,
	savePath string,
) error {
	api := client.API()

	if strings.TrimSpace(newUsername) != "" {
		cleanU := strings.TrimPrefix(strings.TrimSpace(newUsername), "@")
		u, err := api.AccountUpdateUsername(ctx, cleanU)
		if err != nil {
			log.Printf("[AUTH] Предупреждение: не удалось установить @%s: %v", cleanU, err)
		} else if usr, ok := u.(*tg.User); ok {
			log.Printf("[AUTH] Установлен username: @%s", usr.Username)
		}
	}

	self, err := client.Self(ctx)
	if err != nil {
		return err
	}

	nearest, err := api.HelpGetNearestDC(ctx)
	thisDC := storage.Account().DCID
	if err == nil && nearest.ThisDC > 0 {
		thisDC = nearest.ThisDC
	}

	if setPrivacy {
		if err := tgtransport.ConfigureCallPrivacy(ctx, api); err != nil {
			log.Printf("[AUTH] Предупреждение настройки приватности звонков: %v", err)
		} else {
			log.Printf("[PRIVACY] user_id=%d -> privacyKeyPhoneCall=Everybody, privacyKeyPhoneP2P=Nobody ✅", self.ID)
		}
	}

	err = storage.UpdateMeta(func(a *tgsession.AccountSession) {
		a.UserID = self.ID
		a.AccessHash = self.AccessHash
		a.Username = self.Username
		if self.Phone != "" {
			a.Phone = self.Phone
		}
		if thisDC > 0 {
			a.DCID = thisDC
		}
		if a.Name == "" {
			if self.Username != "" {
				a.Name = self.Username
			} else {
				a.Name = fmt.Sprintf("tg_%d", self.ID)
			}
		}
	})
	if err != nil {
		return err
	}

	finalAcc := storage.Account()
	if savePath != "" {
		if err := tgsession.SaveAccountFile(savePath, &finalAcc); err != nil {
			return fmt.Errorf("save session %s: %w", savePath, err)
		}
	}

	unameDisp := "(нет username)"
	if finalAcc.Username != "" {
		unameDisp = "@" + finalAcc.Username
	}
	fmt.Printf("✅ АККАУНТ ГОТОВ | user_id=%d | dc_id=%d | username=%s | phone=+%s",
		finalAcc.UserID, finalAcc.DCID, unameDisp, strings.TrimPrefix(finalAcc.Phone, "+"))
	if savePath != "" {
		fmt.Printf(" | file=%s", savePath)
	}
	fmt.Println()

	if finalAcc.Role == "server" && finalAcc.Username == "" {
		log.Printf("⚠️ ВНИМАНИЕ: серверный аккаунт user_id=%d не имеет @username! Рекомендуется задать -set-username, чтобы любые клиентские аккаунты могли резолвить его access_hash.", finalAcc.UserID)
	}
	return nil
}
