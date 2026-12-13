package tgauth

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gotd/td/telegram"
	"github.com/gotd/td/telegram/auth"
	"github.com/gotd/td/telegram/dcs"
	"github.com/gotd/td/tg"
	"github.com/gotd/td/tgerr"

	"tgcalltunnel/pkg/mtproxy"
	"tgcalltunnel/pkg/tgsession"
	"tgcalltunnel/pkg/tgtransport"
)

// InteractiveOptions configures a machine-readable interactive Telegram login session.
type InteractiveOptions struct {
	APIID            int
	APIHash          string
	Phone            string
	Role             string // "client" or "server"
	Name             string
	ProxyLink        string
	SetUsername      string
	AutoUsername     bool // if true and Role=="server" and account has no username, auto-generate one
	ConfigurePrivacy bool
	OutFile          string // exact output .json path (optional)
	OutDir           string // directory to save <role>_<user_id>_dc<dc>.json (optional)
	Stdin            io.Reader
	Stdout           io.Writer
}

type eventEnvelope struct {
	writer io.Writer
	mu     sync.Mutex
}

func (e *eventEnvelope) emit(event string, payload interface{}) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = fmt.Fprintf(e.writer, "AUTH_EVENT|%s|%s\n", event, string(b))
}

type stdinLineBroker struct {
	ch chan string
}

func newStdinLineBroker(r io.Reader) *stdinLineBroker {
	b := &stdinLineBroker{ch: make(chan string, 16)}
	go func() {
		defer close(b.ch)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				b.ch <- line
			}
		}
	}()
	return b
}

func (b *stdinLineBroker) waitPrefix(ctx context.Context, prefix string) (string, error) {
	upperPrefix := strings.ToUpper(prefix) + "|"
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case line, ok := <-b.ch:
			if !ok {
				return "", errors.New("stdin closed before receiving " + prefix)
			}
			if strings.EqualFold(line, "CANCEL") || strings.EqualFold(line, "STOP") {
				return "", errors.New("авторизация отменена пользователем")
			}
			if len(line) >= len(upperPrefix) && strings.EqualFold(line[:len(upperPrefix)], upperPrefix) {
				return strings.TrimSpace(line[len(upperPrefix):]), nil
			}
		}
	}
}

// RunInteractiveAuth executes a machine-readable login flow over Stdout/Stdin:
//   AUTH_EVENT|CONNECTING|{...}
//   AUTH_EVENT|NEED_CODE|{"phone":"...","code_type":"..."}  <-- expects "CODE|12345" on Stdin
//   AUTH_EVENT|NEED_2FA|{"hint":"..."}                      <-- expects "PASSWORD|secret" on Stdin
//   AUTH_EVENT|OK|{session, saved_path, privacy_configured}
//   AUTH_EVENT|ERROR|{"code":"...","message":"..."}
func RunInteractiveAuth(ctx context.Context, opts InteractiveOptions) error {
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	out := &eventEnvelope{writer: opts.Stdout}

	fail := func(code string, err error) error {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		out.emit("ERROR", map[string]string{
			"code":    code,
			"message": msg,
		})
		if err == nil {
			return errors.New(code)
		}
		return err
	}

	phone := strings.TrimSpace(opts.Phone)
	if phone == "" {
		return fail("MISSING_PHONE", errors.New("не указан номер телефона"))
	}
	if !strings.HasPrefix(phone, "+") {
		phone = "+" + phone
	}
	if opts.APIID <= 0 || strings.TrimSpace(opts.APIHash) == "" {
		return fail("MISSING_API_CREDENTIALS", errors.New("не указаны Telegram API ID и API Hash (получите на my.telegram.org)"))
	}

	var resolver dcs.Resolver
	proxyDesc := "direct"
	if strings.TrimSpace(opts.ProxyLink) != "" {
		pcfg, err := mtproxy.ParseLink(opts.ProxyLink)
		if err != nil {
			return fail("INVALID_PROXY", fmt.Errorf("некорректная ссылка MTProxy: %w", err))
		}
		resolver, err = pcfg.Resolver(nil)
		if err != nil {
			return fail("PROXY_INIT_FAILED", err)
		}
		proxyDesc = fmt.Sprintf("%s (%s)", pcfg.Addr(), pcfg.ModeLabel())
	}

	out.emit("CONNECTING", map[string]string{
		"phone": phone,
		"proxy": proxyDesc,
		"role":  opts.Role,
	})

	acc := &tgsession.AccountSession{
		Name:          opts.Name,
		Role:          opts.Role,
		Phone:         phone,
		APIID:         opts.APIID,
		APIHash:       strings.TrimSpace(opts.APIHash),
		DeviceModel:   "Android Device",
		SystemVersion: "Android 14",
		AppVersion:    "11.5.0",
	}
	storage := tgsession.NewStorage(acc, false)

	client := telegram.NewClient(acc.APIID, acc.APIHash, telegram.Options{
		SessionStorage:   storage,
		Resolver:         resolver,
		NoUpdates:        true,
		DialTimeout:      20 * time.Second,
		MigrationTimeout: 25 * time.Second,
		Device: telegram.DeviceConfig{
			DeviceModel:    acc.DeviceModel,
			SystemVersion:  acc.SystemVersion,
			AppVersion:     acc.AppVersion,
			SystemLangCode: "ru",
			LangCode:       "ru",
		},
	})

	broker := newStdinLineBroker(opts.Stdin)

	err := client.Run(ctx, func(ctx context.Context) error {
		api := client.API()

		sentClass, err := client.Auth().SendCode(ctx, phone, auth.SendCodeOptions{})
		if err != nil {
			return fmt.Errorf("sendCode: %w", err)
		}

		var phoneCodeHash string
		codeType := "Telegram"
		timeoutSec := 120

		switch sc := sentClass.(type) {
		case *tg.AuthSentCode:
			phoneCodeHash = sc.PhoneCodeHash
			codeType = describeSentCodeType(sc.Type)
			if sc.Timeout > 0 {
				timeoutSec = sc.Timeout
			}
		case *tg.AuthSentCodeSuccess:
			// Already authorized without needing code
		default:
			return fmt.Errorf("unexpected auth.sendCode response: %T", sentClass)
		}

		if phoneCodeHash != "" {
			out.emit("NEED_CODE", map[string]interface{}{
				"phone":       phone,
				"code_type":   codeType,
				"timeout_sec": timeoutSec,
			})

			code, err := broker.waitPrefix(ctx, "CODE")
			if err != nil {
				return err
			}
			code = strings.ReplaceAll(strings.ReplaceAll(code, " ", ""), "-", "")

			_, signInErr := client.Auth().SignIn(ctx, phone, code, phoneCodeHash)
			if signInErr != nil {
				if errors.Is(signInErr, auth.ErrPasswordAuthNeeded) || tgerr.Is(signInErr, "SESSION_PASSWORD_NEEDED") {
					hint := ""
					if pwdInfo, perr := api.AccountGetPassword(ctx); perr == nil && pwdInfo != nil {
						hint = pwdInfo.Hint
					}
					out.emit("NEED_2FA", map[string]string{
						"phone": phone,
						"hint":  hint,
					})
					password, perr := broker.waitPrefix(ctx, "PASSWORD")
					if perr != nil {
						return perr
					}
					if _, perr := client.Auth().Password(ctx, password); perr != nil {
						return fmt.Errorf("2FA password check failed: %w", perr)
					}
				} else {
					return fmt.Errorf("signIn: %w", signInErr)
				}
			}
		}

		self, err := client.Self(ctx)
		if err != nil {
			return fmt.Errorf("fetch self user: %w", err)
		}

		// Configure username if requested or auto-username enabled for server accounts without username
		desiredUsername := strings.TrimPrefix(strings.TrimSpace(opts.SetUsername), "@")
		if desiredUsername == "" && opts.AutoUsername && opts.Role == "server" && self.Username == "" {
			var rbuf [4]byte
			_, _ = rand.Read(rbuf[:])
			desiredUsername = fmt.Sprintf("tgsrv_%s", hex.EncodeToString(rbuf[:]))
		}
		usernameWarning := ""
		if desiredUsername != "" && !strings.EqualFold(self.Username, desiredUsername) {
			uClass, uerr := api.AccountUpdateUsername(ctx, desiredUsername)
			if uerr != nil {
				usernameWarning = fmt.Sprintf("Не удалось установить @%s: %v", desiredUsername, uerr)
			} else if u, ok := uClass.(*tg.User); ok {
				self = u
			}
		}

		thisDC := storage.Account().DCID
		if near, nerr := api.HelpGetNearestDC(ctx); nerr == nil && near.ThisDC > 0 {
			thisDC = near.ThisDC
		}

		privacyOK := false
		if opts.ConfigurePrivacy {
			if perr := tgtransport.ConfigureCallPrivacy(ctx, api); perr == nil {
				privacyOK = true
			}
		}

		_ = storage.UpdateMeta(func(a *tgsession.AccountSession) {
			a.UserID = self.ID
			a.AccessHash = self.AccessHash
			a.Username = self.Username
			if self.Phone != "" {
				a.Phone = "+" + strings.TrimPrefix(self.Phone, "+")
			}
			if thisDC > 0 {
				a.DCID = thisDC
			}
			if a.Name == "" {
				if self.Username != "" {
					a.Name = "@" + self.Username
				} else {
					a.Name = fmt.Sprintf("tg_%d", self.ID)
				}
			}
		})

		finalSession := storage.Account()
		savedPath := strings.TrimSpace(opts.OutFile)
		if savedPath == "" && strings.TrimSpace(opts.OutDir) != "" {
			prefix := opts.Role
			if prefix == "" {
				prefix = "account"
			}
			fname := fmt.Sprintf("%s_%d_dc%d.json", prefix, finalSession.UserID, finalSession.DCID)
			savedPath = filepath.Join(opts.OutDir, fname)
		}
		if savedPath != "" {
			if serr := tgsession.SaveAccountFile(savedPath, &finalSession); serr != nil {
				return fmt.Errorf("save session file %s: %w", savedPath, serr)
			}
		}

		out.emit("OK", map[string]interface{}{
			"session":            finalSession,
			"saved_path":         savedPath,
			"privacy_configured": privacyOK,
			"username_warning":   usernameWarning,
		})
		return nil
	})

	if err != nil {
		code := "AUTH_FAILED"
		var rpcErr *tgerr.Error
		if errors.As(err, &rpcErr) && rpcErr.Type != "" {
			code = rpcErr.Type
		}
		return fail(code, err)
	}
	return nil
}

func describeSentCodeType(t tg.AuthSentCodeTypeClass) string {
	switch t.(type) {
	case *tg.AuthSentCodeTypeApp:
		return "Код в приложении Telegram"
	case *tg.AuthSentCodeTypeSMS:
		return "SMS-сообщение"
	case *tg.AuthSentCodeTypeCall:
		return "Звонок"
	case *tg.AuthSentCodeTypeFlashCall:
		return "Flash-звонок"
	case *tg.AuthSentCodeTypeMissedCall:
		return "Пропущенный вызов"
	case *tg.AuthSentCodeTypeEmailCode:
		return "Email-код"
	default:
		return "Код подтверждения Telegram"
	}
}

// SessionCheckResult reports the live verification status of a stored AccountSession.
type SessionCheckResult struct {
	Index             int                      `json:"index"`
	OK                bool                     `json:"ok"`
	Status            string                   `json:"status"` // "ok", "flood_wait", "dead", "error"
	FloodWaitSec      int                      `json:"flood_wait_sec,omitempty"`
	PrivacyConfigured bool                     `json:"privacy_configured"`
	Error             string                   `json:"error,omitempty"`
	Session           tgsession.AccountSession `json:"session"`
}

// CheckAccountSession connects one AccountSession (optionally via MTProxy), refreshes its user_id/dc_id/username,
// ensures call privacy is configured, and classifies its health.
func CheckAccountSession(ctx context.Context, acc tgsession.AccountSession, fallbackAPIID int, fallbackAPIHash string, resolver dcs.Resolver, setPrivacy bool) SessionCheckResult {
	res := SessionCheckResult{
		Session: acc,
		Status:  "error",
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	apiID := acc.APIID
	if apiID == 0 {
		apiID = fallbackAPIID
	}
	apiHash := acc.APIHash
	if apiHash == "" {
		apiHash = fallbackAPIHash
	}
	if apiID == 0 || apiHash == "" {
		apiID = telegram.TestAppID
		apiHash = telegram.TestAppHash
	}

	st := tgsession.NewStorage(&acc, acc.FilePath() != "")
	cl := telegram.NewClient(apiID, apiHash, telegram.Options{
		SessionStorage: st,
		Resolver:       resolver,
		NoUpdates:      true,
		DialTimeout:    15 * time.Second,
	})

	err := cl.Run(cctx, func(ctx context.Context) error {
		self, err := cl.Self(ctx)
		if err != nil {
			return err
		}
		dc := st.Account().DCID
		if near, nerr := cl.API().HelpGetNearestDC(ctx); nerr == nil && near.ThisDC > 0 {
			dc = near.ThisDC
		}
		if setPrivacy {
			if perr := tgtransport.ConfigureCallPrivacy(ctx, cl.API()); perr == nil {
				res.PrivacyConfigured = true
			}
		}
		return st.UpdateMeta(func(a *tgsession.AccountSession) {
			a.UserID = self.ID
			a.AccessHash = self.AccessHash
			a.Username = self.Username
			if self.Phone != "" {
				a.Phone = "+" + strings.TrimPrefix(self.Phone, "+")
			}
			if dc > 0 {
				a.DCID = dc
			}
			if a.Name == "" {
				if self.Username != "" {
					a.Name = "@" + self.Username
				} else {
					a.Name = fmt.Sprintf("tg_%d", self.ID)
				}
			}
		})
	})

	res.Session = st.Account()
	if err != nil {
		res.Error = err.Error()
		kind, wait := tgtransport.ClassifyError(err)
		switch kind {
		case tgtransport.ErrFloodWait:
			res.Status = "flood_wait"
			res.FloodWaitSec = int(wait.Seconds())
		case tgtransport.ErrAccountDead:
			res.Status = "dead"
		default:
			res.Status = "error"
		}
		return res
	}

	res.OK = true
	res.Status = "ok"
	return res
}
