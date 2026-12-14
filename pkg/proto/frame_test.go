package proto

import (
	"bytes"
	"testing"
)

func TestBatchAndAddressesRoundTrip(t *testing.T) {
	targets := []string{
		"1.1.1.1:53",
		"example.com:443",
		"[2606:4700:4700::1111]:443",
	}
	for _, tgt := range targets {
		enc, err := EncodeTargetAddr(tgt)
		if err != nil {
			t.Fatalf("EncodeTargetAddr(%s): %v", tgt, err)
		}
		dec, n, err := DecodeTargetAddr(enc)
		if err != nil || n != len(enc) || dec != tgt {
			t.Fatalf("DecodeTargetAddr(%s) -> %q (n=%d, len=%d, err=%v)", tgt, dec, n, len(enc), err)
		}
	}

	openAddr, _ := EncodeTargetAddr("api.ipify.org:443")
	f1 := Frame{Type: FrameOpen, StreamID: 7, Payload: openAddr}
	f2 := NewDataFrame(7, 0, []byte("GET / HTTP/1.1\r\nHost: api.ipify.org\r\n\r\n"))
	f3 := NewWinAckFrame(7, 4096)
	f4 := NewFinFrame(7, 1)

	ref := FileRefPayload{
		MsgID:         123,
		DocID:         987654321,
		AccessHash:    -555444333222111,
		DCID:          2,
		Size:          131072,
		Nonce:         [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		FileReference: []byte{0xAA, 0xBB, 0xCC},
	}
	f5 := Frame{Type: FrameFileRef, StreamID: 0, Payload: ref.Encode()}

	wire := EncodeBatch([]Frame{f1, f2, f3, f4, f5})
	decoded, err := DecodeBatch(wire)
	if err != nil {
		t.Fatalf("DecodeBatch: %v", err)
	}
	if len(decoded) != 5 {
		t.Fatalf("expected 5 frames, got %d", len(decoded))
	}

	seq, data, err := ParseDataFrame(decoded[1].Payload)
	if err != nil || seq != 0 || !bytes.Contains(data, []byte("api.ipify.org")) {
		t.Fatalf("ParseDataFrame mismatch: seq=%d data=%q err=%v", seq, data, err)
	}

	gotRef, err := DecodeFileRefPayload(decoded[4].Payload)
	if err != nil || gotRef.DocID != ref.DocID || gotRef.AccessHash != ref.AccessHash || !bytes.Equal(gotRef.FileReference, ref.FileReference) {
		t.Fatalf("DecodeFileRefPayload mismatch: %+v vs %+v (err=%v)", gotRef, ref, err)
	}
}

func TestHelloPayloadV1AndV2RoundTrip(t *testing.T) {
	v1Raw := EncodeHelloPayload(HelloPayload{ClusterID: 0x1122334455667788})
	if len(v1Raw) != 8 {
		t.Fatalf("expected 8-byte v1 hello, got %d", len(v1Raw))
	}
	v1Dec, err := DecodeHelloPayload(v1Raw)
	if err != nil || v1Dec.ClusterID != 0x1122334455667788 || v1Dec.HasTuning {
		t.Fatalf("v1 decode mismatch: %+v err=%v", v1Dec, err)
	}

	v2 := HelloPayload{
		ClusterID:            0xAABBCCDDEEFF0011,
		HasTuning:            true,
		HybridFileDownlink:   true,
		VideoCall:            true,
		BatchIntervalMs:      6,
		MaxChunkBytes:        24576,
		MaxPPS:               30.5,
		MaxInflight:          10,
		StreamWindowBytes:    1024 * 1024,
		HybridThresholdBytes: 98304,
	}
	v2Raw := EncodeHelloPayload(v2)
	if len(v2Raw) != HelloV2PayloadLength {
		t.Fatalf("expected %d-byte v2 hello, got %d", HelloV2PayloadLength, len(v2Raw))
	}
	v2Dec, err := DecodeHelloPayload(v2Raw)
	if err != nil {
		t.Fatalf("DecodeHelloPayload v2: %v", err)
	}
	if v2Dec != v2 {
		t.Fatalf("v2 decode mismatch:\ngot:  %+v\nwant: %+v", v2Dec, v2)
	}
}

