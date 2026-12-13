package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
)

// FrameType identifies a multiplexed L4 control or data frame.
type FrameType uint8

const (
	FrameOpen     FrameType = 0x01
	FrameOpenAck  FrameType = 0x02
	FrameData     FrameType = 0x03
	FrameFin      FrameType = 0x04
	FrameRst      FrameType = 0x05
	FrameWinAck   FrameType = 0x06
	FrameUDPDgram FrameType = 0x07
	FramePing     FrameType = 0x08
	FramePong     FrameType = 0x09
	FrameFileRef  FrameType = 0x0A
	FrameHello    FrameType = 0x0B
)

const (
	FrameHeaderSize = 9 // Type(1) + StreamID(4) + Len(4)
	MaxFramePayload = 4 * 1024 * 1024

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04
)

// IsPriority returns true for interactive control frames that should bypass bulk data queues.
func (t FrameType) IsPriority() bool {
	switch t {
	case FrameOpen, FrameOpenAck, FrameFin, FrameRst, FrameWinAck, FramePing, FramePong, FrameFileRef, FrameHello:
		return true
	default:
		return false
	}
}

// Frame represents a single multiplexed frame inside an encrypted batch.
type Frame struct {
	Type     FrameType
	StreamID uint32
	Payload  []byte
}

// WireSize returns total serialized size of this frame.
func (f Frame) WireSize() int {
	return FrameHeaderSize + len(f.Payload)
}

// AppendTo appends the serialized frame to dst and returns the extended slice.
func (f Frame) AppendTo(dst []byte) []byte {
	var hdr [FrameHeaderSize]byte
	hdr[0] = byte(f.Type)
	binary.BigEndian.PutUint32(hdr[1:5], f.StreamID)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(f.Payload)))
	dst = append(dst, hdr[:]...)
	dst = append(dst, f.Payload...)
	return dst
}

// EncodeBatch serializes multiple frames into a contiguous byte slice.
func EncodeBatch(frames []Frame) []byte {
	total := 0
	for _, f := range frames {
		total += f.WireSize()
	}
	buf := make([]byte, 0, total)
	for _, f := range frames {
		buf = f.AppendTo(buf)
	}
	return buf
}

// DecodeBatch unpacks all frames from a decrypted batch buffer.
func DecodeBatch(buf []byte) ([]Frame, error) {
	var frames []Frame
	off := 0
	for off < len(buf) {
		if len(buf)-off < FrameHeaderSize {
			return nil, errors.New("proto: truncated frame header")
		}
		ft := FrameType(buf[off])
		sid := binary.BigEndian.Uint32(buf[off+1 : off+5])
		plen := int(binary.BigEndian.Uint32(buf[off+5 : off+9]))
		if plen < 0 || plen > MaxFramePayload || off+FrameHeaderSize+plen > len(buf) {
			return nil, fmt.Errorf("proto: invalid frame length %d (rem=%d)", plen, len(buf)-off-FrameHeaderSize)
		}
		var payload []byte
		if plen > 0 {
			payload = make([]byte, plen)
			copy(payload, buf[off+FrameHeaderSize:off+FrameHeaderSize+plen])
		}
		frames = append(frames, Frame{
			Type:     ft,
			StreamID: sid,
			Payload:  payload,
		})
		off += FrameHeaderSize + plen
	}
	return frames, nil
}

// EncodeTargetAddr encodes a host:port target in compact SOCKS5-style binary format.
func EncodeTargetAddr(hostPort string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("proto: split host:port %q: %w", hostPort, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return nil, fmt.Errorf("proto: invalid port %q", portStr)
	}

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 1+4+2)
			out[0] = AddrIPv4
			copy(out[1:5], ip4)
			binary.BigEndian.PutUint16(out[5:7], uint16(portNum))
			return out, nil
		}
		ip6 := ip.To16()
		out := make([]byte, 1+16+2)
		out[0] = AddrIPv6
		copy(out[1:17], ip6)
		binary.BigEndian.PutUint16(out[17:19], uint16(portNum))
		return out, nil
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("proto: invalid domain length %d", len(host))
	}
	out := make([]byte, 1+1+len(host)+2)
	out[0] = AddrDomain
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(portNum))
	return out, nil
}

// DecodeTargetAddr decodes a compact target address and returns host:port and number of bytes consumed.
func DecodeTargetAddr(b []byte) (string, int, error) {
	if len(b) < 4 {
		return "", 0, errors.New("proto: target address too short")
	}
	switch b[0] {
	case AddrIPv4:
		if len(b) < 7 {
			return "", 0, errors.New("proto: truncated IPv4 target")
		}
		ip := net.IP(b[1:5]).String()
		port := binary.BigEndian.Uint16(b[5:7])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), 7, nil
	case AddrIPv6:
		if len(b) < 19 {
			return "", 0, errors.New("proto: truncated IPv6 target")
		}
		ip := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), 19, nil
	case AddrDomain:
		dlen := int(b[1])
		if len(b) < 2+dlen+2 {
			return "", 0, errors.New("proto: truncated domain target")
		}
		host := string(b[2 : 2+dlen])
		port := binary.BigEndian.Uint16(b[2+dlen : 2+dlen+2])
		return net.JoinHostPort(host, strconv.Itoa(int(port))), 2 + dlen + 2, nil
	default:
		return "", 0, fmt.Errorf("proto: unknown address type 0x%02x", b[0])
	}
}

// NewDataFrame packs a stream data chunk with its monotonic per-stream ChunkSeq.
func NewDataFrame(streamID uint32, chunkSeq uint32, data []byte) Frame {
	p := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(p[0:4], chunkSeq)
	copy(p[4:], data)
	return Frame{
		Type:     FrameData,
		StreamID: streamID,
		Payload:  p,
	}
}

// ParseDataFrame extracts ChunkSeq and raw data slice from a FrameData payload.
func ParseDataFrame(payload []byte) (uint32, []byte, error) {
	if len(payload) < 4 {
		return 0, nil, errors.New("proto: FrameData payload missing chunkSeq")
	}
	seq := binary.BigEndian.Uint32(payload[0:4])
	return seq, payload[4:], nil
}

// NewFinFrame packs a FIN with the next expected ChunkSeq so EOF is delivered only after all prior chunks arrive.
func NewFinFrame(streamID uint32, finalSeq uint32) Frame {
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], finalSeq)
	return Frame{
		Type:     FrameFin,
		StreamID: streamID,
		Payload:  p[:],
	}
}

// ParseFinFrame extracts finalSeq from a FrameFin payload.
func ParseFinFrame(payload []byte) (uint32, bool) {
	if len(payload) < 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(payload[:4]), true
}

// NewWinAckFrame creates a flow-control window credit update frame.
func NewWinAckFrame(streamID uint32, consumed uint32) Frame {
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], consumed)
	return Frame{
		Type:     FrameWinAck,
		StreamID: streamID,
		Payload:  p[:],
	}
}

// ParseWinAckFrame parses consumed bytes from a FrameWinAck payload.
func ParseWinAckFrame(payload []byte) (uint32, error) {
	if len(payload) < 4 {
		return 0, errors.New("proto: short WinAck")
	}
	return binary.BigEndian.Uint32(payload[:4]), nil
}

// FileRefPayload describes an encrypted hybrid_file_downlink document uploaded via Telegram File API.
type FileRefPayload struct {
	MsgID         int32
	DocID         int64
	AccessHash    int64
	DCID          int32
	Size          int32
	Nonce         [12]byte
	FileReference []byte
}

// Encode serializes FileRefPayload for FrameFileRef.
func (r FileRefPayload) Encode() []byte {
	out := make([]byte, 4+8+8+4+4+12+2+len(r.FileReference))
	binary.BigEndian.PutUint32(out[0:4], uint32(r.MsgID))
	binary.BigEndian.PutUint64(out[4:12], uint64(r.DocID))
	binary.BigEndian.PutUint64(out[12:20], uint64(r.AccessHash))
	binary.BigEndian.PutUint32(out[20:24], uint32(r.DCID))
	binary.BigEndian.PutUint32(out[24:28], uint32(r.Size))
	copy(out[28:40], r.Nonce[:])
	binary.BigEndian.PutUint16(out[40:42], uint16(len(r.FileReference)))
	copy(out[42:], r.FileReference)
	return out
}

// DecodeFileRefPayload unpacks a FileRefPayload from FrameFileRef.
func DecodeFileRefPayload(b []byte) (FileRefPayload, error) {
	var r FileRefPayload
	if len(b) < 42 {
		return r, errors.New("proto: short FileRefPayload")
	}
	r.MsgID = int32(binary.BigEndian.Uint32(b[0:4]))
	r.DocID = int64(binary.BigEndian.Uint64(b[4:12]))
	r.AccessHash = int64(binary.BigEndian.Uint64(b[12:20]))
	r.DCID = int32(binary.BigEndian.Uint32(b[20:24]))
	r.Size = int32(binary.BigEndian.Uint32(b[24:28]))
	copy(r.Nonce[:], b[28:40])
	refLen := int(binary.BigEndian.Uint16(b[40:42]))
	if len(b) < 42+refLen {
		return r, errors.New("proto: truncated FileReference")
	}
	r.FileReference = make([]byte, refLen)
	copy(r.FileReference, b[42:42+refLen])
	return r, nil
}
