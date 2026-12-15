package muxsession

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const relayBatchFlags = unix.MSG_DONTWAIT

func UDPBatchReader(socket *net.UDPConn) func([]ipv4.Message, int) (int, error) {
	fallback := ipv4.NewPacketConn(socket).ReadBatch
	raw, err := socket.SyscallConn()
	if err != nil || socket.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		return fallback
	}
	r := &linuxUDPReader{raw: raw, fallback: fallback}
	r.poll = r.receive
	return r.read
}

// keep the native descriptors with the socket's only reader. x/net's
// general-purpose batch path allocates a fresh address for every record.
// dual-stack sockets and scatter reads keep that path.
type linuxUDPReader struct {
	udpSources
	raw         syscall.RawConn
	poll        func(uintptr) bool
	fallback    func([]ipv4.Message, int) (int, error)
	headers     [DatagramBurst]unix.Mmsghdr
	vectors     [DatagramBurst]unix.Iovec
	addresses   [DatagramBurst]unix.RawSockaddrInet4
	size, count uintptr
	errno       syscall.Errno
}

func (r *linuxUDPReader) receive(fd uintptr) bool {
	for {
		r.count, _, r.errno = unix.RawSyscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.headers[0])), r.size, unix.MSG_DONTWAIT, 0, 0)
		if r.errno != unix.EINTR {
			return r.errno != unix.EAGAIN
		}
	}
}

func (r *linuxUDPReader) read(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if flags != 0 {
		return r.fallback(ms, flags)
	}
	n := min(len(ms), DatagramBurst)
	for i, m := range ms[:n] {
		if len(m.Buffers) != 1 || len(m.Buffers[0]) == 0 {
			return r.fallback(ms, flags)
		}
		r.vectors[i].Base = &m.Buffers[0][0]
		r.vectors[i].SetLen(len(m.Buffers[0]))
		h := &r.headers[i].Hdr
		*h = unix.Msghdr{Name: (*byte)(unsafe.Pointer(&r.addresses[i])), Namelen: unix.SizeofSockaddrInet4,
			Iov: &r.vectors[i], Iovlen: 1, Control: unsafe.SliceData(m.OOB)}
		h.SetControllen(len(m.OOB))
	}
	r.size = uintptr(n)
	err := r.raw.Read(r.poll)
	runtime.KeepAlive(ms)
	if err != nil {
		return 0, err
	}
	if r.errno == unix.ENOSYS || r.errno == unix.EOPNOTSUPP {
		return 0, errors.ErrUnsupported
	}
	if r.errno != 0 {
		return 0, r.errno
	}
	if r.count == 0 || r.count > r.size {
		return 0, unix.EIO
	}
	for i := range int(r.count) {
		m, h, a := &ms[i], &r.headers[i], &r.addresses[i]
		if h.Hdr.Namelen != unix.SizeofSockaddrInet4 || a.Family != unix.AF_INET ||
			uint64(h.Len) > uint64(len(m.Buffers[0])) || uint64(h.Hdr.Controllen) > uint64(len(m.OOB)) {
			return i, unix.EIO
		}
		m.N, m.NN, m.Flags = int(h.Len), int(h.Hdr.Controllen), int(h.Hdr.Flags)
		port := int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&a.Port))[:]))
		m.Addr = r.source(a.Addr, port, m.Buffers[0][:m.N])
	}
	return int(r.count), nil
}

type udpSegments struct {
	message [1]ipv4.Message
	packets [DatagramBurst][]byte
	control [sourceQUICOOBBytes]byte
}

var segmentPool = sync.Pool{New: func() any { return new(udpSegments) }}

// Linux can split one scatter/gather write into separate UDP datagrams.
// each segment is already independently sealed. only combine equal-sized
// records (and an optional short tail) with identical routing information.
func (s *udpSegments) pack(ms []ipv4.Message) (int, bool) {
	first := ms[0]
	addr, ok := first.Addr.(*net.UDPAddr)
	if !ok || addr == nil || len(first.Buffers) != 1 || len(first.OOB)+unix.CmsgSpace(2) > len(s.control) {
		return 0, false
	}
	size, total := len(first.Buffers[0]), 0
	for i, m := range ms {
		if m.Addr != addr || !bytes.Equal(m.OOB, first.OOB) || len(m.Buffers) != 1 {
			return 0, false
		}
		n := len(m.Buffers[0])
		if n == 0 || n > size || n < size && i != len(ms)-1 || total+n > 65507 {
			return 0, false
		}
		s.packets[i] = m.Buffers[0]
		total += n
	}
	offset := copy(s.control[:], first.OOB)
	oob := s.control[:offset+unix.CmsgSpace(2)]
	clear(oob[offset:])
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[offset]))
	header.Level, header.Type = unix.SOL_UDP, unix.UDP_SEGMENT
	header.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[offset+unix.CmsgLen(0):], uint16(size))
	s.message[0] = ipv4.Message{Buffers: s.packets[:len(ms)], Addr: addr, OOB: oob}
	return total, true
}

func UDPBatchWriter(socket *net.UDPConn) func([]ipv4.Message, int) (int, error) {
	write := ipv4.NewPacketConn(socket).WriteBatch
	var unsupported atomic.Bool
	return func(ms []ipv4.Message, flags int) (int, error) {
		if len(ms) < 2 || len(ms) > DatagramBurst || unsupported.Load() {
			return write(ms, flags)
		}
		s := segmentPool.Get().(*udpSegments)
		defer func() {
			clear(s.packets[:len(ms)])
			s.message[0] = ipv4.Message{}
			segmentPool.Put(s)
		}()
		total, ok := s.pack(ms)
		if !ok {
			return write(ms, flags)
		}
		n, err := write(s.message[:], flags)
		if n == 1 {
			if s.message[0].N != total {
				return 0, errors.Join(io.ErrShortWrite, err)
			}
			for i := range ms {
				ms[i].N = len(ms[i].Buffers[0])
			}
			return len(ms), err
		}
		// no segment was submitted. unsupported sockets and routes keep
		// sendmmsg, including its ordinary per-datagram MTU errors.
		if n <= 0 && (errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) ||
			errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE)) {
			unsupported.Store(true)
			return write(ms, flags)
		}
		return n, err
	}
}
