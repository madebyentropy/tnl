package muxsession

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const relayBatchFlags = unix.MSG_DONTWAIT

// x/sys has no libSystem bindings for these two operations. unsupported
// kernels fall back to ReadMsgUDP and single-message sendmsg.
//
//lint:ignore SA1019 use the Darwin batch ABI until x/sys exports a wrapper.
const sendBatchOp = unix.SYS_SENDMSG_X

//lint:ignore SA1019 use the Darwin batch ABI until x/sys exports a wrapper.
const receiveBatchOp = unix.SYS_RECVMSG_X

// Darwin's msghdr_x appends the transferred length to the usual msghdr.
// descriptors are private to one reader or writer. the runtime poller still
// owns descriptor lifetime, blocking and deadline cancellation.
type darwinMessage struct {
	unix.Msghdr
	length uint64
}

type darwinBatch struct {
	raw                    syscall.RawConn
	headers                [DatagramBurst]darwinMessage
	vectors                [DatagramBurst]unix.Iovec
	addresses              [DatagramBurst]unix.RawSockaddrInet4
	spare                  [DatagramBurst]ipv4.Message
	next, end              int
	poll                   func(uintptr) bool
	op, size, flags, count uintptr
	errno                  syscall.Errno
	udpSources
}

func newDarwinBatch(socket *net.UDPConn) *darwinBatch {
	if socket.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		return nil
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return nil
	}
	b := &darwinBatch{raw: raw}
	b.poll = b.transferReady
	return b
}

// one reader or serialized writer owns the arguments and result. keep the
// same poll callback across bursts. only the runtime poller waits for I/O;
// the descriptor and the syscall are both explicitly nonblocking.
func (b *darwinBatch) transferReady(fd uintptr) bool {
	for {
		b.count, _, b.errno = unix.RawSyscall6(b.op, fd, uintptr(unsafe.Pointer(&b.headers[0])), b.size, b.flags, 0, 0)
		if b.errno != unix.EINTR {
			return b.errno != unix.EAGAIN || b.op == sendBatchOp
		}
	}
}

func UDPBatchReader(socket *net.UDPConn) func([]ipv4.Message, int) (int, error) {
	b := newDarwinBatch(socket)
	if b == nil {
		return nil
	}
	return b.read
}

// quic-go lends only one buffer on Darwin. drain a ready burst on the
// first read and copy subsequent records into the caller's own slots.
// the physical reader is the only owner of these descriptors.
func (b *darwinBatch) read(messages []ipv4.Message, flags int) (int, error) {
	if b.next == b.end && (len(messages) != 1 || flags != 0) {
		return b.transfer(messages, flags, false)
	}
	if len(messages) == 0 {
		return 0, nil
	}
	if len(messages[0].Buffers) != 1 || flags != 0 {
		return 0, errors.ErrUnsupported
	}
	if b.next == b.end {
		if b.spare[0].Buffers == nil {
			for i := range b.spare {
				b.spare[i].Buffers = [][]byte{make([]byte, sourceQUICPacketBytes)}
				b.spare[i].OOB = make([]byte, sourceQUICOOBBytes)
			}
		}
		n, err := b.transfer(b.spare[:], 0, false)
		if err != nil {
			return 0, err
		}
		b.next, b.end = 0, n
	}
	src, dst := &b.spare[b.next], &messages[0]
	b.next++
	dst.N = copy(dst.Buffers[0], src.Buffers[0][:src.N])
	dst.NN = copy(dst.OOB, src.OOB[:src.NN])
	dst.Addr, dst.Flags = src.Addr, src.Flags
	if dst.N < src.N {
		dst.Flags |= unix.MSG_TRUNC
	}
	if dst.NN < src.NN {
		dst.Flags |= unix.MSG_CTRUNC
	}
	return 1, nil
}

func UDPBatchWriter(socket *net.UDPConn) func([]ipv4.Message, int) (int, error) {
	single := ipv4.NewPacketConn(socket).WriteBatch
	if socket.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		// Darwin needs an IPv4-mapped sockaddr_in6 for an IPv4 destination
		// on a dual-stack socket. x/net chooses sockaddr_in from the peer
		// alone. preserve the socket family, reply metadata and MSG_DONTWAIT.
		raw, err := socket.SyscallConn()
		if err != nil {
			return nil
		}
		return func(ms []ipv4.Message, flags int) (int, error) {
			if len(ms) == 0 {
				return 0, nil
			}
			m := &ms[0]
			dst, ok := m.Addr.(*net.UDPAddr)
			if !ok || dst == nil || dst.IP.To4() == nil {
				return single(ms, flags)
			}
			addr := unix.SockaddrInet6{Port: dst.Port, Addr: [16]byte(dst.IP.To16())}
			var sendErr error
			err := raw.Write(func(fd uintptr) bool {
				for {
					m.N, sendErr = unix.SendmsgBuffers(int(fd), m.Buffers, m.OOB, &addr, flags|unix.MSG_DONTWAIT)
					if sendErr != unix.EINTR {
						return true
					}
				}
			})
			if err != nil {
				return 0, err
			}
			if sendErr != nil {
				return 0, sendErr
			}
			m.NN = len(m.OOB)
			return 1, nil
		}
	}
	b := newDarwinBatch(socket)
	if b == nil {
		return single
	}
	var mu sync.Mutex
	return func(messages []ipv4.Message, flags int) (int, error) {
		mu.Lock()
		n, err := b.transfer(messages, flags, true)
		mu.Unlock()
		if n == 0 && err == errors.ErrUnsupported {
			return single(messages, flags)
		}
		return n, err
	}
}

func (b *darwinBatch) transfer(messages []ipv4.Message, flags int, write bool) (int, error) {
	n := min(len(messages), DatagramBurst)
	if n == 0 {
		return 0, nil
	}
	for i, m := range messages[:n] {
		if len(m.Buffers) != 1 || len(m.Buffers[0]) == 0 {
			return 0, errors.ErrUnsupported
		}
		addr := &b.addresses[i]
		if write {
			dst, ok := m.Addr.(*net.UDPAddr)
			if !ok || dst.IP.To4() == nil || dst.Port < 1 || dst.Port > 65535 || len(m.OOB) != 0 {
				return 0, errors.ErrUnsupported
			}
			*addr = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Addr: [4]byte(dst.IP.To4())}
			binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&addr.Port))[:], uint16(dst.Port))
		}
		b.vectors[i] = unix.Iovec{Base: &m.Buffers[0][0], Len: uint64(len(m.Buffers[0]))}
		b.headers[i] = darwinMessage{Msghdr: unix.Msghdr{
			Name: &addr.Len, Namelen: unix.SizeofSockaddrInet4, Iov: &b.vectors[i], Iovlen: 1,
			Control: unsafe.SliceData(m.OOB), Controllen: uint32(len(m.OOB)),
		}}
	}
	b.size, b.flags = uintptr(n), uintptr(flags|unix.MSG_DONTWAIT)
	var err error
	if write {
		b.op = sendBatchOp
		err = b.raw.Write(b.poll)
	} else {
		b.op = receiveBatchOp
		err = b.raw.Read(b.poll)
	}
	runtime.KeepAlive(messages)
	if err != nil {
		return 0, err
	}
	count, errno := b.count, b.errno
	if errno == unix.ENOSYS || errno == unix.EOPNOTSUPP || errno == unix.EINVAL {
		return 0, errors.ErrUnsupported
	}
	if errno != 0 {
		return 0, errno
	}
	if count > uintptr(n) || count == 0 {
		return 0, unix.EIO
	}
	for i := range int(count) {
		m, h := &messages[i], &b.headers[i]
		if write {
			// sendmsg_x returns the number of complete datagrams.
			m.N = len(m.Buffers[0])
			continue
		}
		a := &b.addresses[i]
		if h.Namelen != unix.SizeofSockaddrInet4 || a.Family != unix.AF_INET || h.length > uint64(len(m.Buffers[0])) || int(h.Controllen) > len(m.OOB) {
			return i, unix.EIO
		}
		m.N, m.NN, m.Flags = int(h.length), int(h.Controllen), int(h.Flags)
		port := int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&a.Port))[:]))
		m.Addr = b.source(a.Addr, port, m.Buffers[0][:m.N])
	}
	return int(count), nil
}
