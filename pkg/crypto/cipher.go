package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	KeySize          = chacha20poly1305.KeySize   // 32
	NonceSize        = chacha20poly1305.NonceSize // 12
	TagOverhead      = chacha20poly1305.Overhead  // 16
	PacketMagic      = byte(0xA7)
	HeaderSize       = 1 + 1 + 4 + 8 // magic(1) + padLen(1) + salt(4) + seq(8) = 14 bytes
	replayWindowSize = 4096
)

// GeneratePSK generates a cryptographically random 32-byte hex PSK (64 hex chars).
func GeneratePSK() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// DeriveKey derives a 32-byte ChaCha20-Poly1305 key from a password/PSK using HKDF-SHA256.
func DeriveKey(psk string, purpose string) ([]byte, error) {
	if psk == "" {
		return nil, errors.New("crypto: empty PSK password")
	}
	if purpose == "" {
		purpose = "mux-frame/chacha20poly1305"
	}
	key := make([]byte, KeySize)
	r := hkdf.New(
		sha256.New,
		[]byte(psk),
		[]byte("TgCallTunnel-HKDF-v1"),
		[]byte(purpose),
	)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, fmt.Errorf("crypto: hkdf derive: %w", err)
	}
	return key, nil
}

type saltWindow struct {
	mu      sync.Mutex
	maxSeq  uint64
	seen    map[uint64]struct{}
	started bool
}

func (w *saltWindow) checkAndMark(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.started {
		w.started = true
		w.maxSeq = seq
		w.seen = make(map[uint64]struct{}, 256)
		w.seen[seq] = struct{}{}
		return true
	}
	if seq+replayWindowSize < w.maxSeq {
		return false
	}
	if _, dup := w.seen[seq]; dup {
		return false
	}
	if seq > w.maxSeq {
		w.maxSeq = seq
		if len(w.seen) > replayWindowSize*2 {
			cutoff := uint64(0)
			if w.maxSeq > replayWindowSize {
				cutoff = w.maxSeq - replayWindowSize
			}
			for k := range w.seen {
				if k < cutoff {
					delete(w.seen, k)
				}
			}
		}
	}
	w.seen[seq] = struct{}{}
	return true
}

// Box provides authenticated ChaCha20-Poly1305 packet & file-block encryption with HKDF key derivation and replay protection.
type Box struct {
	frameAEAD cipher.AEAD
	fileAEAD  cipher.AEAD
	salt      uint32
	seq       atomic.Uint64
	maxPad    int

	windowsMu sync.Mutex
	windows   map[uint32]*saltWindow
}

// NewBox initializes a ChaCha20-Poly1305 Box from a server PSK password.
func NewBox(psk string, maxPadding int) (*Box, error) {
	frameKey, err := DeriveKey(psk, "mux-frame/chacha20poly1305")
	if err != nil {
		return nil, err
	}
	fileKey, err := DeriveKey(psk, "hybrid-file/chacha20poly1305")
	if err != nil {
		return nil, err
	}
	frameAEAD, err := chacha20poly1305.New(frameKey)
	if err != nil {
		return nil, err
	}
	fileAEAD, err := chacha20poly1305.New(fileKey)
	if err != nil {
		return nil, err
	}
	var saltBuf [4]byte
	if _, err := rand.Read(saltBuf[:]); err != nil {
		return nil, err
	}
	if maxPadding < 0 {
		maxPadding = 0
	}
	if maxPadding > 64 {
		maxPadding = 64
	}
	return &Box{
		frameAEAD: frameAEAD,
		fileAEAD:  fileAEAD,
		salt:      binary.BigEndian.Uint32(saltBuf[:]),
		maxPad:    maxPadding,
		windows:   make(map[uint32]*saltWindow),
	}, nil
}

// Overhead returns the maximum byte overhead added by SealPacket (header + AEAD tag + maxPad).
func (b *Box) Overhead() int {
	return HeaderSize + TagOverhead + b.maxPad
}

// SealPacket encrypts a batch payload with ChaCha20-Poly1305, AAD header, and optional random padding.
func (b *Box) SealPacket(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("crypto: empty plaintext")
	}
	seq := b.seq.Add(1)

	padLen := 0
	if b.maxPad > 0 {
		var r [1]byte
		if _, err := rand.Read(r[:]); err != nil {
			return nil, err
		}
		padLen = int(r[0]) % (b.maxPad + 1)
	}

	totalLen := HeaderSize + len(plaintext) + TagOverhead + padLen
	out := make([]byte, totalLen)
	out[0] = PacketMagic
	out[1] = byte(padLen)
	binary.BigEndian.PutUint32(out[2:6], b.salt)
	binary.BigEndian.PutUint64(out[6:14], seq)

	// Nonce is [4B salt][8B seq] == out[2:14]
	nonce := out[2:14]
	aad := out[:HeaderSize]
	sealed := b.frameAEAD.Seal(out[HeaderSize:HeaderSize], nonce, plaintext, aad)

	if padLen > 0 {
		padStart := HeaderSize + len(sealed)
		if _, err := rand.Read(out[padStart : padStart+padLen]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// OpenPacket authenticates, checks anti-replay, and decrypts a signaling packet.
func (b *Box) OpenPacket(wire []byte) ([]byte, error) {
	if len(wire) < HeaderSize+TagOverhead+1 {
		return nil, errors.New("crypto: packet too short")
	}
	if wire[0] != PacketMagic {
		return nil, errors.New("crypto: invalid packet magic")
	}
	padLen := int(wire[1])
	if HeaderSize+TagOverhead+padLen >= len(wire) {
		return nil, errors.New("crypto: invalid padding length")
	}
	salt := binary.BigEndian.Uint32(wire[2:6])
	seq := binary.BigEndian.Uint64(wire[6:14])

	nonce := wire[2:14]
	aad := wire[:HeaderSize]
	cipherEnd := len(wire) - padLen

	plain, err := b.frameAEAD.Open(nil, nonce, wire[HeaderSize:cipherEnd], aad)
	if err != nil {
		return nil, fmt.Errorf("crypto: authentication failed: %w", err)
	}

	b.windowsMu.Lock()
	win, ok := b.windows[salt]
	if !ok {
		if len(b.windows) > 256 {
			// Evict oldest arbitrary entry to cap memory
			for k := range b.windows {
				delete(b.windows, k)
				break
			}
		}
		win = &saltWindow{}
		b.windows[salt] = win
	}
	b.windowsMu.Unlock()

	if !win.checkAndMark(seq) {
		return nil, errors.New("crypto: replayed or expired packet rejected")
	}
	return plain, nil
}

// SealFileBlock encrypts a large hybrid downlink block using a random 12-byte nonce and the file subkey.
func (b *Box) SealFileBlock(plaintext []byte) (blob []byte, nonce [NonceSize]byte, err error) {
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, nonce, err
	}
	out := make([]byte, len(plaintext)+TagOverhead)
	b.fileAEAD.Seal(out[:0], nonce[:], plaintext, nonce[:])
	return out, nonce, nil
}

// OpenFileBlock decrypts a large hybrid downlink block using its 12-byte nonce.
func (b *Box) OpenFileBlock(ciphertext []byte, nonce [NonceSize]byte) ([]byte, error) {
	if len(ciphertext) < TagOverhead {
		return nil, errors.New("crypto: file block too short")
	}
	return b.fileAEAD.Open(nil, nonce[:], ciphertext, nonce[:])
}
