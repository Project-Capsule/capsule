//go:build linux

package helper

// SCM_RIGHTS send side of the handoff (the receive side is in
// privs_linux_amd64.go). Linux-tagged because the msghdr layout and the
// sendmsg call are OS-specific; the child handoff only ever runs on Linux.

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SendFDs sends one SCM_RIGHTS message carrying every fd, over a
// net.Conn's raw syscall connection. The one-byte data payload carries the
// fd count so the receiver can detect truncation.
func SendFDs(c interface {
	SyscallConn() (syscall.RawConn, error)
}, fds []int) error {
	rawConn, err := c.SyscallConn()
	if err != nil {
		return fmt.Errorf("helper: syscallconn: %w", err)
	}
	if len(fds) > 255 {
		return fmt.Errorf("helper: too many fds to send: %d", len(fds))
	}
	rights := unix.UnixRights(fds...)
	count := []byte{byte(len(fds))}
	iov := unix.Iovec{Base: &count[0], Len: 1}
	msg := unix.Msghdr{
		Iov:        &iov,
		Iovlen:     1,
		Control:    &rights[0],
		Controllen: uint64(len(rights)),
	}
	var werr error
	err = rawConn.Write(func(fd uintptr) bool {
		_, _, errno := unix.RawSyscall(unix.SYS_SENDMSG, fd,
			uintptr(unsafe.Pointer(&msg)), unix.MSG_NOSIGNAL)
		if errno != 0 {
			werr = errno
			return false
		}
		return true
	})
	if err != nil {
		return err
	}
	return werr
}
