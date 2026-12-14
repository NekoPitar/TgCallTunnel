package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gotd/td/telegram/dcs"

	"tgcalltunnel/pkg/crypto"
	"tgcalltunnel/pkg/mtproxy"
	"tgcalltunnel/pkg/tgsession"
	"tgcalltunnel/pkg/tgtransport"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	var (
		proxyLink   = flag.String("proxy", "", "MTProto прокси для клиента (caller), напр. https://t.me/proxy?server=...&port=443&secret=ee...")
		calleeProxy = flag.String("callee-proxy", "", "Опциональный MTProto прокси для сервера (callee); по умолчанию прямое подключение")
		callerPath  = flag.String("caller", "", "Файл сессии аккаунта-клиента (.json)")
		calleePath  = flag.String("callee", "", "Файл сессии аккаунта-сервера (.json)")
		apiID       = flag.Int("api-id", 0, "Fallback API ID (если не сохранён в файле сессии)")
		apiHash     = flag.String("api-hash", "", "Fallback API Hash (если не сохранён в файле сессии)")
		stepSec     = flag.Int("step-sec", 5, "Длительность каждой ступени теста PPS (сек)")
		maxTestPPS  = flag.Int("max-test-pps", 25, "Максимальный тестируемый PPS до остановки (защита от длинного FLOOD_WAIT)")
		fileKB      = flag.Int("file-kb", 256, "Размер тестового блока для замера upload.saveFilePart / upload.getFile (КБ)")
		holdSec     = flag.Int("hold-sec", 15, "Время удержания звонка без медиапотока для проверки стабильности (сек)")
		videoCall   = flag.Bool("video", false, "Использовать режим видеозвонка (phone.requestCall video=true)")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Println("╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║           TgCallTunnel — Разведка и Бенчмарк (probe)        ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	// 1. Always probe MTProxy first
	var callerResolver dcs.Resolver
	if strings.TrimSpace(*proxyLink) != "" {
		pcfg, err := mtproxy.ParseLink(*proxyLink)
		if err != nil {
			log.Fatalf("[PROBE] Некорректная ссылка -proxy: %v", err)
		}
		fmt.Printf("[1/5] Проверка MTProxy: %s [%s]\n", pcfg.Addr(), pcfg.ModeLabel())
		res := mtproxy.Probe(ctx, pcfg, 15*time.Second)
		if !res.OK {
			log.Fatalf("[PROBE] ❌ MTProxy недоступен: %s", res.Error)
		}
		fmt.Printf("      ✅ MTProxy OK | Steady RTT: %d мс | ProxyDC: %d | NearestDC: %d | Country: %s\n",
			res.RTTMillis, res.ThisDC, res.NearestDC, res.Country)

		callerResolver, err = pcfg.Resolver(nil)
		if err != nil {
			log.Fatalf("[PROBE] Resolver init: %v", err)
		}
	}

	if *callerPath == "" || *calleePath == "" {
		fmt.Println("\nℹ️ Сессии -caller и -callee не указаны — выполнена только проверка Fake-TLS MTProxy.")
		fmt.Println("   Для полного живого бенчмарка звонка и гибридного канала запустите:")
		fmt.Println("   tgcall-probe -caller client1.json -callee server1.json -proxy '<ссылка>'")
		return
	}

	var calleeResolver dcs.Resolver
	if strings.TrimSpace(*calleeProxy) != "" {
		cp, err := mtproxy.ParseLink(*calleeProxy)
		if err != nil {
			log.Fatalf("[PROBE] Ошибка -callee-proxy: %v", err)
		}
		calleeResolver, err = cp.Resolver(nil)
		if err != nil {
			log.Fatalf("[PROBE] Callee resolver: %v", err)
		}
	}

	callerList, err := tgsession.LoadFromPath(ctx, *callerPath)
	if err != nil {
		log.Fatalf("[PROBE] Ошибка чтения -caller: %v", err)
	}
	calleeList, err := tgsession.LoadFromPath(ctx, *calleePath)
	if err != nil {
		log.Fatalf("[PROBE] Ошибка чтения -callee: %v", err)
	}
	callerAcc := callerList[0]
	calleeAcc := calleeList[0]

	// Receiving channels for signaling benchmark
	callerRxCh := make(chan []byte, 256)
	calleeRxCh := make(chan []byte, 256)

	var calleeCallAtomic atomic.Pointer[tgtransport.CallSession]
	calleeAcceptedCh := make(chan *tgtransport.CallSession, 1)

	calleeNode, err := tgtransport.NewAccountNode(tgtransport.NodeOptions{
		Account:         calleeAcc,
		PersistSession:  true,
		FallbackAPIID:   *apiID,
		FallbackAPIHash: *apiHash,
		Resolver:        calleeResolver,
		OnIncomingCall: func(call *tgtransport.CallSession, setHandler func(onData func([]byte))) {
			calleeCallAtomic.Store(call)
			setHandler(func(data []byte) {
				// Echo magic 0xE1 immediately for RTT measurement
				if len(data) >= 9 && data[0] == 0xE1 {
					reply := make([]byte, len(data))
					copy(reply, data)
					reply[0] = 0xE2
					go func() {
						sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
						defer cancel()
						_ = call.SendSignaling(sctx, reply)
					}()
					return
				}
				select {
				case calleeRxCh <- data:
				default:
				}
			})
			select {
			case calleeAcceptedCh <- call:
			default:
			}
		},
	})
	if err != nil {
		log.Fatalf("[PROBE] Callee node init: %v", err)
	}

	callerNode, err := tgtransport.NewAccountNode(tgtransport.NodeOptions{
		Account:         callerAcc,
		PersistSession:  true,
		FallbackAPIID:   *apiID,
		FallbackAPIHash: *apiHash,
		Resolver:        callerResolver,
	})
	if err != nil {
		log.Fatalf("[PROBE] Caller node init: %v", err)
	}

	nodeCtx, cancelNodes := context.WithCancel(ctx)
	defer cancelNodes()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := calleeNode.Run(nodeCtx); err != nil && !errors.IsContext(err) {
			log.Printf("[PROBE] Callee session exited: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := callerNode.Run(nodeCtx); err != nil && !errors.IsContext(err) {
			log.Printf("[PROBE] Caller session exited: %v", err)
		}
	}()

	select {
	case <-calleeNode.Ready():
	case <-time.After(25 * time.Second):
		log.Fatal("[PROBE] Таймаут подключения аккаунта-сервера (callee)")
	}
	select {
	case <-callerNode.Ready():
	case <-time.After(25 * time.Second):
		log.Fatal("[PROBE] Таймаут подключения аккаунта-клиента (caller) через MTProxy")
	}

	cSelf := callerNode.Account()
	sSelf := calleeNode.Account()
	fmt.Printf("      Caller: user_id=%d (DC%d, @%s) | Callee: user_id=%d (DC%d, @%s)\n",
		cSelf.UserID, cSelf.DCID, cSelf.Username, sSelf.UserID, sSelf.DCID, sSelf.Username)

	// 2. Call Handshake + RTT test
	fmt.Println("\n[2/5] Честный DH-хендшейк 1-на-1 звонка и замер RTT сигналинга...")
	dialStart := time.Now()
	dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
	callerCall, err := callerNode.DialCall(dctx, tgsession.ServerPeer{
		UserID:   sSelf.UserID,
		Username: sSelf.Username,
		Phone:    sSelf.Phone,
		DCID:     sSelf.DCID,
	}, *videoCall, func(data []byte) {
		select {
		case callerRxCh <- data:
		default:
		}
	})
	dcancel()
	if err != nil {
		log.Fatalf("[PROBE] ❌ Ошибка установки звонка: %v", err)
	}
	defer func() {
		fmt.Println("\n[CLEANUP] Завершаем тестовый звонок через phone.discardCall...")
		_ = callerCall.Discard(context.Background())
	}()

	var calleeCall *tgtransport.CallSession
	select {
	case calleeCall = <-calleeAcceptedCh:
	case <-time.After(10 * time.Second):
		log.Fatal("[PROBE] Таймаут подтверждения звонка на стороне callee")
	}
	handshakeMs := time.Since(dialStart).Milliseconds()
	fmt.Printf("      ✅ Звонок активен! CallID=%d | Fingerprint=%d | Хендшейк=%d мс\n",
		callerCall.CallID, callerCall.KeyFingerprint, handshakeMs)

	// Measure Signaling Ping-Pong RTT (8 samples)
	var rtts []float64
	for i := 0; i < 8; i++ {
		pkt := make([]byte, 32)
		pkt[0] = 0xE1
		sentAt := time.Now()
		binary.BigEndian.PutUint64(pkt[1:9], uint64(sentAt.UnixNano()))
		if err := callerCall.SendSignaling(ctx, pkt); err != nil {
			log.Printf("      Ping #%d send error: %v", i+1, err)
			break
		}
		select {
		case resp := <-callerRxCh:
			if len(resp) >= 9 && resp[0] == 0xE2 {
				ms := float64(time.Since(sentAt).Microseconds()) / 1000.0
				rtts = append(rtts, ms)
			}
		case <-time.After(6 * time.Second):
			log.Printf("      Ping #%d timeout", i+1)
		}
	}
	if len(rtts) > 0 {
		sort.Float64s(rtts)
		sum := 0.0
		for _, v := range rtts {
			sum += v
		}
		p95 := rtts[int(float64(len(rtts)-1)*0.95)]
		fmt.Printf("      ✅ Signaling RTT (%d проб): min=%.1f мс | avg=%.1f мс | p95=%.1f мс | max=%.1f мс\n",
			len(rtts), rtts[0], sum/float64(len(rtts)), p95, rtts[len(rtts)-1])
	}

	// 3. Probe Max Signaling Payload Size
	fmt.Println("\n[3/5] Замер максимального размера data в phone.sendSignalingData...")
	testSizes := []int{1024, 2048, 4096, 8192, 12288, 16384, 24576, 32768, 49152, 61440}
	maxWorkingBytes := 0
	drainChan(calleeRxCh)

	for _, sz := range testSizes {
		buf := make([]byte, sz)
		_, _ = rand.Read(buf)
		buf[0] = 0xD5
		binary.BigEndian.PutUint32(buf[1:5], uint32(sz))

		sctx, scancel := context.WithTimeout(ctx, 8*time.Second)
		err := callerCall.SendSignaling(sctx, buf)
		scancel()
		if err != nil {
			fmt.Printf("      ✖ %d байт -> отклонено RPC: %v\n", sz, err)
			break
		}
		// Wait for callee delivery
		delivered := false
		deadline := time.After(6 * time.Second)
	waitDeliver:
		for {
			select {
			case got := <-calleeRxCh:
				if len(got) == sz && bytes.Equal(got[:16], buf[:16]) {
					delivered = true
					break waitDeliver
				}
			case <-deadline:
				break waitDeliver
			}
		}
		if !delivered {
			fmt.Printf("      ✖ %d байт -> принято RPC, но не доставлено за 6с\n", sz)
			break
		}
		maxWorkingBytes = sz
		fmt.Printf("      ✅ %d байт (%.1f КБ) -> доставлено без потерь\n", sz, float64(sz)/1024.0)
		time.Sleep(150 * time.Millisecond)
	}

	recommendedChunk := 8192
	if maxWorkingBytes > 0 {
		recommendedChunk = (maxWorkingBytes * 3) / 4
		if recommendedChunk > 16384 {
			recommendedChunk = 16384
		}
		if recommendedChunk < 1024 {
			recommendedChunk = maxWorkingBytes
		}
	}

	// 4. Sustained PPS test up to maxTestPPS
	fmt.Printf("\n[4/5] Замер устойчивого PPS (до %d pps, шаг %d сек) до FLOOD_WAIT...\n", *maxTestPPS, *stepSec)
	safePPS := 8
	chunkForPPS := recommendedChunk
	if chunkForPPS > 8192 {
		chunkForPPS = 8192
	}
	if chunkForPPS < 512 {
		chunkForPPS = 1024
	}

	for pps := 5; pps <= *maxTestPPS; pps += 5 {
		drainChan(calleeRxCh)
		interval := time.Second / time.Duration(pps)
		totalPackets := pps * (*stepSec)
		sentOK := 0
		var hitFlood time.Duration

		stepStart := time.Now()
		for i := 0; i < totalPackets; i++ {
			t0 := time.Now()
			payload := make([]byte, chunkForPPS)
			payload[0] = 0xB7
			err := callerCall.SendSignaling(ctx, payload)
			if err != nil {
				kind, wait := tgtransport.ClassifyError(err)
				if kind == tgtransport.ErrFloodWait {
					hitFlood = wait
					fmt.Printf("      ⚠️ На %d pps получен FLOOD_WAIT_%d! Останавливаем рост PPS.\n", pps, int(wait.Seconds()))
				} else {
					fmt.Printf("      ⚠️ На %d pps ошибка отправки: %v\n", pps, err)
				}
				break
			}
			sentOK++
			if sleep := interval - time.Since(t0); sleep > 0 {
				time.Sleep(sleep)
			}
		}
		elapsed := time.Since(stepStart).Seconds()
		if hitFlood > 0 {
			break
		}
		// Give 500ms for in-flight packets to arrive
		time.Sleep(500 * time.Millisecond)
		rcvd := len(calleeRxCh)
		drainChan(calleeRxCh)
		kbps := (float64(sentOK*chunkForPPS) / 1024.0) / elapsed
		safePPS = pps
		fmt.Printf("      ✅ %d pps выдержано (%d/%d отправлено, ≥%d получено, ~%.1f КБ/с)\n",
			pps, sentOK, totalPackets, rcvd, kbps)
	}

	// 5. Hybrid File API Benchmark (upload.saveFilePart + messages.sendMedia + upload.getFile)
	fmt.Printf("\n[5/5] Тест гибридного файлового канала (%d КБ: upload.saveFilePart -> upload.getFile через MTProxy)...\n", *fileKB)
	box, _ := crypto.NewBox("probe-benchmark-psk", 0)
	rawBlock := make([]byte, (*fileKB)*1024)
	_, _ = rand.Read(rawBlock)
	cipherBlob, nonce, _ := box.SealFileBlock(rawBlock)

	upStart := time.Now()
	ref, err := calleeCall.UploadHybridBlock(ctx, cipherBlob, nonce)
	upDur := time.Since(upStart)
	if err != nil {
		fmt.Printf("      ⚠️ Hybrid upload ошибка: %v\n", err)
	} else {
		upKBps := (float64(len(cipherBlob)) / 1024.0) / upDur.Seconds()
		dlStart := time.Now()
		dlBlob, dlErr := tgtransport.DownloadHybridBlock(ctx, callerNode.Client(), callerNode.API(), ref)
		dlDur := time.Since(dlStart)
		if dlErr != nil {
			fmt.Printf("      ⚠️ Hybrid upload OK (%.1f КБ/с), но upload.getFile ошибка: %v\n", upKBps, dlErr)
		} else {
			plainCheck, openErr := box.OpenFileBlock(dlBlob, ref.Nonce)
			if openErr != nil || !bytes.Equal(plainCheck, rawBlock) {
				fmt.Printf("      ❌ Ошибка проверки целостности скачанного блока: %v\n", openErr)
			} else {
				dlKBps := (float64(len(dlBlob)) / 1024.0) / dlDur.Seconds()
				fmt.Printf("      ✅ Hybrid File OK! Upload: %.1f КБ/с (%d мс) | Download via MTProxy: %.1f КБ/с (%d мс)\n",
					upKBps, upDur.Milliseconds(), dlKBps, dlDur.Milliseconds())
			}
		}
	}

	// Hold empty call without media to verify survival
	if *holdSec > 0 {
		fmt.Printf("\n[HOLD] Проверка удержания звонка без UDP-медиа (%d сек)...\n", *holdSec)
		holdTimer := time.NewTimer(time.Duration(*holdSec) * time.Second)
		keepTicker := time.NewTicker(5 * time.Second)
		defer holdTimer.Stop()
		defer keepTicker.Stop()

		survived := true
	holdLoop:
		for {
			select {
			case <-ctx.Done():
				break holdLoop
			case <-callerCall.Done():
				survived = false
				fmt.Println("      ⚠️ Звонок был сброшен сервером Telegram до окончания теста удержания!")
				break holdLoop
			case <-keepTicker.C:
				_ = callerCall.SendSignaling(ctx, []byte{0x00, 0x01})
			case <-holdTimer.C:
				break holdLoop
			}
		}
		if survived {
			fmt.Printf("      ✅ Звонок стабильно прожил %d сек без единого UDP медиа-пакета!\n", *holdSec)
		}
	}

	recPPS := float64(safePPS) * 0.8
	if recPPS < 6 {
		recPPS = 6
	}
	recTuning := tgsession.PoolTuning{
		ActivePairs:          2,
		BatchIntervalMs:      25,
		MaxChunkBytes:        recommendedChunk,
		MaxPPS:               recPPS,
		StreamWindowBytes:    256 * 1024,
		HybridFileDownlink:   true,
		HybridThresholdBytes: 96 * 1024,
		CallMaxLifetimeSec:   1800,
	}
	tuningJSON, _ := json.MarshalIndent(recTuning, "", "  ")
	fmt.Printf("\n═══ Рекомендуемый блок tuning по итогам калибровки ═══\n%s\n", string(tuningJSON))
}

func drainChan(ch chan []byte) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

type errorsHelper struct{}

var errors errorsHelper

func (errorsHelper) IsContext(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "context canceled") || strings.Contains(err.Error(), "context deadline")
}
