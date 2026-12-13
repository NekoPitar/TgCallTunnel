//go:build linux || android

package tun2socks

import (
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// RecvTunFD listens on an abstract (or filesystem) Unix domain socket and receives a single
// TUN file descriptor sent by Android's TunFdBridge via SCM_RIGHTS.
// Listening on the Go side before Android calls VpnService.Builder.establish() eliminates connect() races.
func RecvTunFD(sockPath string) (*os.File, error) {
	if !strings.HasPrefix(sockPath, "@") {
		_ = os.Remove(sockPath)
	}
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("tun-fd-sock resolve %q: %w", sockPath, err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("tun-fd-sock listen %q: %w", sockPath, err)
	}
	defer ln.Close()

	uc, err := ln.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("tun-fd-sock accept: %w", err)
	}
	defer uc.Close()

	buf := make([]byte, 4)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("tun-fd-sock readmsg: %w", err)
	}

	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("tun-fd-sock parse cmsg: %w", err)
	}
	if len(scms) == 0 {
		return nil, fmt.Errorf("tun-fd-sock: 0 control messages received")
	}
	fds, err := unix.ParseUnixRights(&scms[0])
	if err != nil {
		return nil, fmt.Errorf("tun-fd-sock parse rights: %w", err)
	}
	if len(fds) == 0 {
		return nil, fmt.Errorf("tun-fd-sock: no fd in SCM_RIGHTS")
	}
	return os.NewFile(uintptr(fds[0]), "tun0"), nil
}
