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

// UDPBatchReader must be the socket's only reader. call it with flags
// zero: once UDP_GRO is active, the next packet may already be in memory.
func UDPBatchReader(socket *net.UDPConn) func([]ipv4.Message, int) (int, error) {
	fallback := ipv4.NewPacketConn(socket).ReadBatch
	raw, err := socket.SyscallConn()
	if err != nil || socket.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		return fallback
	}
	r := &linuxUDPReader{raw: raw, socket: socket, fallback: fallback}
	r.poll = r.receive
	return r.read
}

// keep the native descriptors with the socket's only reader. x/net's
// general-purpose batch path allocates a fresh address for every record.
// dual-stack sockets and scatter reads keep that path.
type linuxUDPReader struct {
	udpSources
	raw         syscall.RawConn
	socket      *net.UDPConn
	poll        func(uintptr) bool
	fallback    func([]ipv4.Message, int) (int, error)
	headers     [DatagramBurst]unix.Mmsghdr
	vectors     [DatagramBurst]unix.Iovec
	addresses   [DatagramBurst]unix.RawSockaddrInet4
	size, count uintptr
	errno       syscall.Errno
	groups      *udpGroups
	checked     bool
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
	if r.groups != nil {
		return r.readGroups(ms, flags)
	}
	if flags != 0 {
		return r.fallback(ms, flags)
	}
	ms = ms[:min(len(ms), DatagramBurst)]
	for _, m := range ms {
		if len(m.Buffers) != 1 || len(m.Buffers[0]) == 0 {
			return r.fallback(ms, flags)
		}
	}
	n, err := r.batch(ms)
	// establish recvmmsg support before enabling coalescing. a socket
	// falling back to single reads must never see a combined payload.
	if !r.checked && err == nil {
		r.checked = true
		var enabled bool
		if err := r.raw.Control(func(fd uintptr) {
			enabled = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil
		}); err == nil && enabled {
			// subsequent reads use only the group's own buffers.
			clear(r.headers[:])
			clear(r.vectors[:])
			r.groups = newUDPGroups()
		}
	}
	return n, err
}

func (r *linuxUDPReader) batch(ms []ipv4.Message) (int, error) {
	for i, m := range ms {
		r.vectors[i].Base = &m.Buffers[0][0]
		r.vectors[i].SetLen(len(m.Buffers[0]))
		h := &r.headers[i].Hdr
		*h = unix.Msghdr{Name: (*byte)(unsafe.Pointer(&r.addresses[i])), Namelen: unix.SizeofSockaddrInet4,
			Iov: &r.vectors[i], Iovlen: 1, Control: unsafe.SliceData(m.OOB)}
		h.SetControllen(len(m.OOB))
	}
	r.size = uintptr(len(ms))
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
	messages [DatagramBurst]ipv4.Message
	packets  [DatagramBurst][]byte
	control  [DatagramBurst / 2][sourceQUICOOBBytes]byte
}

var segmentPool = sync.Pool{New: func() any { return new(udpSegments) }}

// Linux can split one message into equal-sized datagrams and a short tail.
// start a new message after each tail, so a run of long/short pairs keeps
// its wire order. each datagram is already independently sealed.
func (s *udpSegments) pack(ms []ipv4.Message) []ipv4.Message {
	first := ms[0]
	addr, ok := first.Addr.(*net.UDPAddr)
	if !ok || addr == nil || len(first.OOB)+unix.CmsgSpace(2) > sourceQUICOOBBytes {
		return nil
	}
	for i, m := range ms {
		if m.Addr != addr || !bytes.Equal(m.OOB, first.OOB) || len(m.Buffers) != 1 || len(m.Buffers[0]) == 0 {
			return nil
		}
		s.packets[i] = m.Buffers[0]
	}
	out := s.messages[:0]
	groups := 0
	for start := 0; start < len(ms); {
		size := len(s.packets[start])
		end := start + 1
		for end < len(ms) {
			next := len(s.packets[end])
			if next > size || (end-start)*size+next > 65507 {
				break
			}
			end++
			if next < size {
				break
			}
		}
		if end == start+1 {
			out = append(out, ms[start])
		} else {
			oob := segmentControl(s.control[groups][:], first.OOB, size)
			out = append(out, ipv4.Message{Buffers: s.packets[start:end:end], Addr: addr, OOB: oob})
			groups++
		}
		start = end
	}
	return out
}

func segmentControl(dst, original []byte, size int) []byte {
	offset := copy(dst, original)
	oob := dst[:offset+unix.CmsgSpace(2)]
	clear(oob[offset:])
	header := (*unix.Cmsghdr)(unsafe.Pointer(&oob[offset]))
	header.Level, header.Type = unix.SOL_UDP, unix.UDP_SEGMENT
	header.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[offset+unix.CmsgLen(0):], uint16(size))
	return oob
}

// sendmmsg reports messages, while the caller accounts for datagrams.
// leave the unsubmitted suffix untouched for its next admission check.
func submittedSegments(ms, sent []ipv4.Message, err error) (int, error) {
	n := 0
	for _, m := range sent {
		last := len(m.Buffers) - 1
		if m.N != last*len(m.Buffers[0])+len(m.Buffers[last]) {
			return n, errors.Join(io.ErrShortWrite, err)
		}
		for _, b := range m.Buffers {
			ms[n].N = len(b)
			n++
		}
	}
	return n, err
}

func UDPBatchWriter(socket *net.UDPConn) func([]ipv4.Message, int) (int, error) {
	write := ipv4.NewPacketConn(socket).WriteBatch
	var unsupported atomic.Bool
	return func(ms []ipv4.Message, flags int) (int, error) {
		if len(ms) < 2 || len(ms) > DatagramBurst || unsupported.Load() {
			return write(ms, flags)
		}
		s := segmentPool.Get().(*udpSegments)
		packed := s.pack(ms)
		defer func() {
			clear(s.packets[:len(ms)])
			clear(packed)
			segmentPool.Put(s)
		}()
		if len(packed) == 0 || len(packed) == len(ms) {
			return write(ms, flags)
		}
		n, err := write(packed, flags)
		if n > len(packed) {
			return 0, errors.Join(io.ErrShortWrite, err)
		}
		if n > 0 {
			return submittedSegments(ms, packed[:n], err)
		}
		// no segment was submitted. unsupported sockets and routes keep
		// sendmmsg, including its ordinary per-datagram MTU errors.
		if errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) ||
			errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE) {
			unsupported.Store(true)
			return write(ms, flags)
		}
		return n, err
	}
}
