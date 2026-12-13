package crypto

import (
	"bytes"
	"testing"
)

func TestBoxSealOpenAndReplay(t *testing.T) {
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatalf("GeneratePSK: %v", err)
	}
	sender, err := NewBox(psk, 16)
	if err != nil {
		t.Fatalf("NewBox sender: %v", err)
	}
	receiver, err := NewBox(psk, 16)
	if err != nil {
		t.Fatalf("NewBox receiver: %v", err)
	}
	wrongReceiver, err := NewBox("wrong-password", 16)
	if err != nil {
		t.Fatalf("NewBox wrong: %v", err)
	}

	msg := []byte("hello over telegram call signaling mux!")
	pkt, err := sender.SealPacket(msg)
	if err != nil {
		t.Fatalf("SealPacket: %v", err)
	}

	// Wrong PSK must fail authentication
	if _, err := wrongReceiver.OpenPacket(pkt); err == nil {
		t.Fatalf("expected wrong PSK to fail OpenPacket")
	}

	// Valid receiver succeeds
	got, err := receiver.OpenPacket(pkt)
	if err != nil {
		t.Fatalf("OpenPacket: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("decrypted payload mismatch: got %q, want %q", got, msg)
	}

	// Replay of exact same packet must be rejected
	if _, err := receiver.OpenPacket(pkt); err == nil {
		t.Fatalf("expected replayed packet to be rejected")
	}

	// File block seal/open
	bigPayload := bytes.Repeat([]byte("ABCD1234"), 16384)
	blob, nonce, err := sender.SealFileBlock(bigPayload)
	if err != nil {
		t.Fatalf("SealFileBlock: %v", err)
	}
	openedBlob, err := receiver.OpenFileBlock(blob, nonce)
	if err != nil {
		t.Fatalf("OpenFileBlock: %v", err)
	}
	if !bytes.Equal(openedBlob, bigPayload) {
		t.Fatalf("file block payload mismatch")
	}
}
