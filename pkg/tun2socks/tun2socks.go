package tun2socks

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"tgcalltunnel/pkg/mux"
)

const (
	defaultNICID = tcpip.NICID(1)
	defaultMTU   = 1500
)

// TunConfig configures the userspace gVisor L4 tun2socks bridge.
type TunConfig struct {
	TunFile *os.File
	MTU     int
	Engine  *mux.Engine
	Logger  *log.Logger
}

// Bridge runs a gVisor userspace TCP/IP stack attached to TunFile, terminating L3 IP packets
// locally and forwarding pure L4 TCP streams & UDP datagrams into mux.Engine (no TCP-over-TCP meltdown).
type Bridge struct {
	cfg    TunConfig
	stack  *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// StartTUN creates and starts the userspace gVisor TCP/IP tun2socks stack on cfg.TunFile.
func StartTUN(parentCtx context.Context, cfg TunConfig) (*Bridge, error) {
	if cfg.TunFile == nil {
		return nil, fmt.Errorf("tun2socks: nil TunFile")
	}
	if cfg.Engine == nil {
		return nil, fmt.Errorf("tun2socks: nil mux Engine")
	}
	if cfg.MTU <= 0 {
		cfg.MTU = defaultMTU
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	// Enable TCP SACK, CUBIC congestion control, and receive buffer auto-tuning for fast local TUN delivery
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)

	ccOpt := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)

	modOpt := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modOpt)

	rcvBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4 * 1024,
		Default: 512 * 1024,
		Max:     4 * 1024 * 1024,
	}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBufOpt)

	sndBufOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     4 * 1024,
		Default: 512 * 1024,
		Max:     4 * 1024 * 1024,
	}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBufOpt)

	ep := channel.New(2048, uint32(cfg.MTU), "")
	if tcpErr := s.CreateNIC(defaultNICID, ep); tcpErr != nil {
		s.Close()
		return nil, fmt.Errorf("tun2socks: CreateNIC: %s", tcpErr)
	}

	// Promiscuous + Spoofing allows gVisor to terminate connections to any destination IP routed into tun0.
	_ = s.SetPromiscuousMode(defaultNICID, true)
	_ = s.SetSpoofing(defaultNICID, true)

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	ctx, cancel := context.WithCancel(parentCtx)
	b := &Bridge{
		cfg:    cfg,
		stack:  s,
		ep:     ep,
		ctx:    ctx,
		cancel: cancel,
	}

	tcpFwd := tcp.NewForwarder(s, 1024*1024, 2048, b.handleTCPForward)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, b.handleUDPForward)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	b.wg.Add(2)
	go b.tunToNetstackLoop()
	go b.netstackToTunLoop()

	return b, nil
}

// Close stops the TUN loops, closes the gVisor stack, and closes the TUN descriptor.
func (b *Bridge) Close() error {
	b.cancel()
	b.ep.Close()
	_ = b.cfg.TunFile.Close()
	b.stack.Close()
	b.wg.Wait()
	return nil
}

func (b *Bridge) tunToNetstackLoop() {
	defer b.wg.Done()
	buf := make([]byte, b.cfg.MTU+128)
	for {
		n, err := b.cfg.TunFile.Read(buf)
		if err != nil {
			if b.ctx.Err() == nil && err != io.EOF {
				b.logf("[TUN] Read stopped: %v", err)
			}
			return
		}
		if n < 20 {
			continue
		}

		var protoNum tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			protoNum = header.IPv4ProtocolNumber
		case 6:
			protoNum = header.IPv6ProtocolNumber
		default:
			continue
		}

		raw := make([]byte, n)
		copy(raw, buf[:n])
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		b.ep.InjectInbound(protoNum, pkt)
		pkt.DecRef()
	}
}

func (b *Bridge) netstackToTunLoop() {
	defer b.wg.Done()
	for {
		pkt := b.ep.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		_, err := b.cfg.TunFile.Write(view.AsSlice())
		view.Release()
		pkt.DecRef()
		if err != nil {
			if b.ctx.Err() == nil {
				b.logf("[TUN] Write error: %v", err)
			}
			return
		}
	}
}

func (b *Bridge) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))

	go func() {
		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		// Disable Nagle's algorithm so interactive Telegram MTProto packets & TLS handshakes flush immediately!
		ep.SocketOptions().SetDelayOption(false)
		ep.SocketOptions().SetKeepAlive(true)

		localConn := gonet.NewTCPConn(&wq, ep)
		defer localConn.Close()

		dctx, cancel := context.WithTimeout(b.ctx, 25*time.Second)
		remoteStream, err := b.cfg.Engine.DialStream(dctx, target)
		cancel()
		if err != nil {
			return
		}
		defer remoteStream.Close()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			cpBuf := make([]byte, 64*1024)
			_, _ = io.CopyBuffer(remoteStream, localConn, cpBuf)
			_ = remoteStream.CloseWrite()
		}()
		go func() {
			defer wg.Done()
			cpBuf := make([]byte, 64*1024)
			_, _ = io.CopyBuffer(localConn, remoteStream, cpBuf)
			_ = localConn.CloseWrite()
		}()
		wg.Wait()
	}()
}

func (b *Bridge) handleUDPForward(r *udp.ForwarderRequest) {
	id := r.ID()
	target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		return
	}
	uconn := gonet.NewUDPConn(&wq, ep)

	go func() {
		defer uconn.Close()
		buf := make([]byte, 65535)
		for {
			_ = uconn.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, err := uconn.Read(buf)
			if err != nil {
				return
			}
			query := make([]byte, n)
			copy(query, buf[:n])

			go func(q []byte) {
				ectx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
				resp, err := b.cfg.Engine.ExchangeUDP(ectx, target, q)
				cancel()
				if err != nil || len(resp) == 0 {
					return
				}
				_ = uconn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, _ = uconn.Write(resp)
			}(query)
		}
	}()
}

func (b *Bridge) logf(format string, args ...interface{}) {
	if b.cfg.Logger != nil {
		b.cfg.Logger.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
