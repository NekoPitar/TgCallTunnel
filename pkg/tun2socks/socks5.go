package tun2socks

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"tgcalltunnel/pkg/mux"
)

// SOCKS5Config configures the local SOCKS5 listener (e.g., 127.0.0.1:1080).
type SOCKS5Config struct {
	ListenAddr string
	Username   string
	Password   string
	Engine     *mux.Engine
}

// RunSOCKS5 runs an RFC 1928 SOCKS5 server (supporting TCP CONNECT and UDP ASSOCIATE) over mux.Engine.
func RunSOCKS5(ctx context.Context, cfg SOCKS5Config) error {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:1080"
	}
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("socks5 listen %s: %w", cfg.ListenAddr, err)
	}
	stopClose := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopClose()
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go handleSOCKS5Conn(ctx, conn, cfg)
	}
}

func handleSOCKS5Conn(ctx context.Context, conn net.Conn, cfg SOCKS5Config) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	needAuth := cfg.Username != "" || cfg.Password != ""
	wantMethod := byte(0x00)
	if needAuth {
		wantMethod = 0x02
	}
	supported := false
	for _, m := range methods {
		if m == wantMethod {
			supported = true
			break
		}
	}
	if !supported {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, wantMethod}); err != nil {
		return
	}

	if needAuth {
		if !authenticateRFC1929(conn, cfg.Username, cfg.Password) {
			return
		}
	}

	// Read request header: [VER=0x05][CMD][RSV=0x00][ATYP]
	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	target, err := readSOCKS5Addr(conn, reqHdr[3])
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch cmd {
	case 0x01: // CONNECT
		dctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		st, err := cfg.Engine.DialStream(dctx, target)
		cancel()
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer st.Close()

		_ = conn.SetDeadline(time.Time{})
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 32*1024)
			_, _ = io.CopyBuffer(st, conn, buf)
			_ = st.CloseWrite()
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 32*1024)
			_, _ = io.CopyBuffer(conn, st, buf)
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		wg.Wait()

	case 0x03: // UDP ASSOCIATE
		handleSOCKS5UDPAssociate(ctx, conn, cfg.Engine)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func authenticateRFC1929(conn net.Conn, wantUser, wantPass string) bool {
	var verULen [2]byte
	if _, err := io.ReadFull(conn, verULen[:]); err != nil || verULen[0] != 0x01 {
		return false
	}
	uBytes := make([]byte, int(verULen[1]))
	if _, err := io.ReadFull(conn, uBytes); err != nil {
		return false
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return false
	}
	pBytes := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(conn, pBytes); err != nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare(uBytes, []byte(wantUser)) == 1
	pOK := subtle.ConstantTimeCompare(pBytes, []byte(wantPass)) == 1
	if !uOK || !pOK {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err == nil
}

func readSOCKS5Addr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		d := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, d); err != nil {
			return "", err
		}
		host = string(d)
	default:
		return "", errors.New("unsupported SOCKS5 ATYP")
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func handleSOCKS5UDPAssociate(ctx context.Context, tcpConn net.Conn, engine *mux.Engine) {
	_ = tcpConn.SetDeadline(time.Time{})
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	uaddr := udpConn.LocalAddr().(*net.UDPAddr)
	ip4 := uaddr.IP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(127, 0, 0, 1).To4()
	}
	reply := []byte{0x05, 0x00, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], 0, 0}
	binary.BigEndian.PutUint16(reply[8:10], uint16(uaddr.Port))
	if _, err := tcpConn.Write(reply); err != nil {
		return
	}

	assocCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Pump local UDP packets over mux.ExchangeUDP
	go func() {
		buf := make([]byte, 65535)
		for {
			n, clientAddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 10 || buf[2] != 0x00 { // FRAG != 0 unsupported
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			go func(cAddr *net.UDPAddr, raw []byte) {
				atyp := raw[3]
				off := 4
				var host string
				switch atyp {
				case 0x01:
					if len(raw) < off+4+2 {
						return
					}
					host = net.IP(raw[off : off+4]).String()
					off += 4
				case 0x04:
					if len(raw) < off+16+2 {
						return
					}
					host = net.IP(raw[off : off+16]).String()
					off += 16
				case 0x03:
					dlen := int(raw[off])
					off++
					if len(raw) < off+dlen+2 {
						return
					}
					host = string(raw[off : off+dlen])
					off += dlen
				default:
					return
				}
				port := binary.BigEndian.Uint16(raw[off : off+2])
				hdrBytes := raw[:off+2]
				payload := raw[off+2:]
				target := net.JoinHostPort(host, strconv.Itoa(int(port)))

				ectx, ecancel := context.WithTimeout(assocCtx, 8*time.Second)
				resp, err := engine.ExchangeUDP(ectx, target, payload)
				ecancel()
				if err != nil {
					return
				}
				out := make([]byte, len(hdrBytes)+len(resp))
				copy(out, hdrBytes)
				copy(out[len(hdrBytes):], resp)
				_, _ = udpConn.WriteToUDP(out, cAddr)
			}(clientAddr, pkt)
		}
	}()

	// Hold UDP association open until TCP control socket closes
	var sink [16]byte
	for {
		if _, err := tcpConn.Read(sink[:]); err != nil {
			return
		}
	}
}
