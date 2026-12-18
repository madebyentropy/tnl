//go:build !js || !wasm

package peer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
	"github.com/pion/ice/v4"
	"github.com/pion/logging"
	"github.com/pion/stun/v4"
)

const (
	iceSocketSessions = 64
	iceSocketQueue    = 64
	// quic-go's shared reader caps UDP packets at 1452 bytes. staying below it
	// lets the dispatcher detect oversized packets rather than deliver truncation.
	iceSocketPacketBytes = 1400
	iceSocketSTUNBytes   = 64
	iceSocketWriteWait   = 100 * time.Millisecond
	// pion can send eight checks per candidate pair before failing it. reserve
	// dispatch for that complete bounded checklist, not just one network family.
	iceSocketTransactions  = tunnelv1.MaxConnectorPeerCandidates * tunnelv1.MaxConnectorPeerCandidates * 8
	iceSocketServers       = 128
	iceTransactionLifetime = 10 * time.Second
)

// socketICEMux replaces only pion's address-keyed UDP dispatch, not its ICE
// engine. requests name the local username fragment; responses name an outbound
// transaction and exact source. neither can steal a sibling's address association.
// discovery still uses pion, over a bounded logical view of the same UDP socket.
type socketICEMux struct {
	packet         net.PacketConn
	discovery      *ice.UniversalUDPMuxDefault
	discoveryConn  *icePacketConn
	localAddresses func() ([]netip.Addr, error)
	mu             sync.Mutex
	conns          map[string]*iceSession
	transactions   map[iceTransactionKey]iceTransaction
	servers        map[netip.AddrPort]struct{}
	discoveries    int
	discoveryCtx   context.Context
	discoveryStop  context.CancelFunc
	discoveryWait  sync.WaitGroup
	closed         bool
	done           chan struct{}
	// admission to the writer need not wait for incoming packet authentication.
	// close takes mu, then session.inputMu (for a candidate), then writeMu.
	writeMu      sync.Mutex
	writes       chan *iceWriteBurst
	queuedWrites atomic.Int32 // datagrams, not bursts
	freeWrites   chan *iceWriteBurst
	batch        *socketBatchWriter
	writeDone    chan struct{}
	once         sync.Once
	err          error
	queueDrops   atomic.Uint64
}

type iceTransactionKey struct {
	id     [stun.TransactionIDSize]byte
	remote netip.AddrPort
}

type iceTransaction struct {
	conn    *icePacketConn
	expires time.Time
	slot    int
}

type iceDatagram struct {
	data   [iceSocketPacketBytes]byte
	size   int
	remote netip.AddrPort
}

var iceDatagrams = sync.Pool{New: func() any { return new(iceDatagram) }}

func (p *iceDatagram) Release() { iceDatagrams.Put(p) }

// one nominated destination, deadline, handoff and wakeup. only the socket
// writer publishes results. a timed out waiter may inspect the finished prefix
// but cannot recycle storage that the socket still owns.
type iceWriteBurst struct {
	conn      *icePacketConn
	remote    netip.AddrPort
	addr      *net.UDPAddr
	expires   time.Time
	ready     chan struct{}
	timer     *time.Timer
	completed atomic.Int32
	requests  []iceSocketWrite
	// the endpoint groups frames by these facts before handing them off.
	direct   *directICE
	revision carrierRevision
	epoch    uint64
	kind     tunnelv1.PeerPacketKind
	whole    bool
}

type iceSocketWrite struct {
	data    []byte
	buffer  *deliveryDatagram
	header  tunnelv1.PeerPacket
	observe PacketObserver
	event   PacketEvent
	result  iceSocketWriteResult
}

type iceSocketWriteResult struct {
	n   int
	err error
}

type iceConnKey struct {
	local netip.AddrPort
	url   string
}

type iceSession struct {
	password        string
	conns           map[iceConnKey]*icePacketConn
	direct          *nominatedSocket
	refs            int
	remotes         map[netip.AddrPort]*icePacketConn
	transactions    []iceTransactionKey
	nextTransaction int

	// readers drain admitted packets independently of socket authentication.
	// dispatch and removal take mux.mu before inputMu, never the reverse.
	inputMu sync.Mutex
	queued  int
}

type icePacketConn struct {
	mux          *socketICEMux
	ufrag        string
	key          iceConnKey
	session      *iceSession
	acceptPacket func([]byte) bool
	consent      func() bool
	queue        []*iceDatagram
	ready        chan struct{}
	done         chan struct{}
	// guarded by mux.mu, including logical references from host/srflx candidates.
	refs int
	// removal holds mux.mu, session.inputMu and mux.writeMu; any protects a read.
	closed bool
	read   deadline
	write  deadline
}

func newICEPacketConn(m *socketICEMux, ufrag string, accept func([]byte) bool) *icePacketConn {
	c := &icePacketConn{mux: m, ufrag: ufrag, session: newICESession(), acceptPacket: accept, queue: make([]*iceDatagram, 0, iceSocketQueue), ready: make(chan struct{}, 1), done: make(chan struct{})}
	c.read.changed, c.write.changed = make(chan struct{}), make(chan struct{})
	return c
}

func newICESession() *iceSession {
	return &iceSession{conns: make(map[iceConnKey]*icePacketConn), remotes: make(map[netip.AddrPort]*icePacketConn)}
}

func prepareSocketICEMux(packet net.PacketConn) *socketICEMux {
	m := &socketICEMux{packet: packet, conns: make(map[string]*iceSession), transactions: make(map[iceTransactionKey]iceTransaction), servers: make(map[netip.AddrPort]struct{}), done: make(chan struct{}), writes: make(chan *iceWriteBurst, iceSocketQueue), freeWrites: make(chan *iceWriteBurst, iceSocketQueue/directBurst), writeDone: make(chan struct{})}
	m.localAddresses = socketInterfaceAddresses
	m.discoveryCtx, m.discoveryStop = context.WithCancel(context.Background())
	m.discoveryConn = newICEPacketConn(m, "", nil)
	logger := &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled}
	m.discovery = ice.NewUniversalUDPMuxDefault(ice.UniversalUDPMuxParams{UDPConn: m.discoveryConn, Logger: logger.NewLogger("ice"), XORMappedAddrCacheTTL: time.Second})
	return m
}

func (m *socketICEMux) start() {
	go m.watchTransport()
	go m.writeLoop()
}

type agentICEMux struct {
	*socketICEMux
	acceptPacket    func([]byte) bool
	includeLoopback bool
	password        string
}

var _ ice.UniversalUDPMux = (*agentICEMux)(nil)

// the agent borrows this view; only the socket owner may close the dispatcher.
func (m *agentICEMux) Close() error { return nil }

func (m *agentICEMux) GetConn(ufrag string, addr net.Addr) (net.PacketConn, error) {
	return m.getConn(ufrag, "", addr)
}

func (m *agentICEMux) getConn(ufrag, url string, addr net.Addr) (net.PacketConn, error) {
	local, ok := iceRemote(addr)
	bound, valid := iceRemote(m.packet.LocalAddr())
	if !ok || !valid || local.Addr().IsUnspecified() || local.Port() != bound.Port() || !bound.Addr().IsUnspecified() && local != bound || len(url) > 2048 {
		return nil, ErrConfiguration
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, net.ErrClosed
	}
	key := iceConnKey{local, url}
	session := m.conns[ufrag]
	if session == nil {
		if ufrag == "" || len(ufrag) > 256 || len(m.conns) >= iceSocketSessions {
			return nil, ErrConfiguration
		}
		session = newICESession()
		session.password = m.password
		m.conns[ufrag] = session
	}
	if session.refs >= tunnelv1.MaxConnectorPeerCandidates {
		return nil, ErrConfiguration
	}
	c := session.conns[key]
	if c == nil {
		c = newICEPacketConn(m.socketICEMux, ufrag, m.acceptPacket)
		c.key, c.session = key, session
		session.conns[key] = c
	}
	c.refs++
	session.refs++
	return &icePacketRef{icePacketConn: c}, nil
}

func (m *agentICEMux) GetConnForURL(ufrag, url string, addr net.Addr) (net.PacketConn, error) {
	return m.getConn(ufrag, url, addr)
}

func (m *agentICEMux) GetListenAddresses() []net.Addr {
	bound, ok := iceRemote(m.packet.LocalAddr())
	if !ok {
		return nil
	}
	ips := []netip.Addr{bound.Addr()}
	if bound.Addr().IsUnspecified() {
		// the discovery mux's default network caches interfaces at construction.
		// enumerate afresh without replacing the shared mux or sibling agents.
		var err error
		ips, err = m.localAddresses()
		if err != nil {
			return nil
		}
	}
	var addresses []net.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if validConnectivityIP(ip) && (!bound.Addr().Is4() || ip.Is4()) && (m.includeLoopback || !ip.IsLoopback()) {
			addresses = append(addresses, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, bound.Port())))
		}
	}
	return addresses
}

func socketInterfaceAddresses() ([]netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addresses {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				ips = append(ips, prefix.Addr())
			}
		}
	}
	return ips, nil
}

func (m *socketICEMux) GetRelayedAddr(net.Addr, time.Duration) (*net.Addr, error) {
	return nil, errors.ErrUnsupported
}

func (m *socketICEMux) GetXORMappedAddr(addr net.Addr, timeout time.Duration) (*stun.XORMappedAddress, error) {
	return m.GetXORMappedAddrContext(context.Background(), addr, timeout)
}

// pion's gatherer uses this optional capability to join discovery immediately
// on agent cancellation rather than waiting for the STUN timeout.
func (m *socketICEMux) GetXORMappedAddrContext(ctx context.Context, addr net.Addr, timeout time.Duration) (*stun.XORMappedAddress, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	remote, ok := iceRemote(addr)
	if !ok || !validConnectivityIP(remote.Addr()) {
		return nil, ErrConfiguration
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, net.ErrClosed
	}
	if _, found := m.servers[remote]; !found && len(m.servers) >= iceSocketServers || m.discoveries >= iceSocketServers {
		m.mu.Unlock()
		return nil, ErrConfiguration
	}
	// pion retains its mapping cache. bound distinct discovery servers for this
	// socket's lifetime, and bound concurrent transactions even for one server.
	m.servers[remote] = struct{}{}
	m.discoveries++
	m.discoveryWait.Add(1)
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.discoveries--
		m.mu.Unlock()
		m.discoveryWait.Done()
	}()
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.discoveryCtx, cancel)
	defer stop()
	defer cancel()
	return m.discovery.GetXORMappedAddrContext(ctx, addr, min(timeout, 2*time.Second))
}

func (m *socketICEMux) RemoveConnByUfrag(ufrag string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if session := m.conns[ufrag]; session != nil {
		for _, c := range session.conns {
			m.removeLocked(c)
		}
	}
}

func (m *socketICEMux) removeLocked(c *icePacketConn) {
	if c.closed {
		return
	}
	if d := c.session.direct; d != nil && c.session.remotes[d.remote] == c {
		m.removeLocked(d.conn)
	}
	c.session.inputMu.Lock()
	defer c.session.inputMu.Unlock()
	m.writeMu.Lock()
	c.closed = true
	close(c.done)
	m.writeMu.Unlock()
	if c.session.conns[c.key] == c {
		delete(c.session.conns, c.key)
		if len(c.session.conns) == 0 && m.conns[c.ufrag] == c.session {
			delete(m.conns, c.ufrag)
		}
	}
	for _, key := range c.session.transactions {
		if transaction, ok := m.transactions[key]; ok && transaction.conn == c {
			delete(m.transactions, key)
		}
	}
	for remote, owner := range c.session.remotes {
		if owner == c {
			delete(c.session.remotes, remote)
		}
	}
	for _, packet := range c.queue {
		packet.Release()
	}
	c.session.queued -= len(c.queue)
	c.queue = nil
}

func (m *socketICEMux) Close() error {
	m.once.Do(func() {
		m.mu.Lock()
		m.stopLocked()
		m.mu.Unlock()
		m.err = errors.Join(m.packet.Close(), m.discovery.Close())
		<-m.done
		<-m.writeDone
		m.discoveryWait.Wait()
	})
	return m.err
}

func (m *socketICEMux) stopLocked() {
	m.writeMu.Lock()
	m.closed = true
	m.writeMu.Unlock()
	m.discoveryStop()
	for _, session := range m.conns {
		for _, c := range session.conns {
			m.removeLocked(c)
		}
	}
	m.removeLocked(m.discoveryConn)
}

func iceRemote(addr net.Addr) (netip.AddrPort, bool) {
	a, ok := addr.(*net.UDPAddr)
	if !ok || a.Port < 1 || a.Port > 65535 {
		return netip.AddrPort{}, false
	}
	p := a.AddrPort()
	if !p.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port()), true
}

func iceFamily(addr netip.AddrPort) int {
	if addr.Addr().Is6() {
		return 1
	}
	return 0
}

// the first borrowed read starts quic-go even before a dial or ICE write.
// socketPacketDispatch already consumes every non-QUIC packet on the physical
// reader. wait here only for cancellation or transport failure.
func (m *socketICEMux) watchTransport() {
	for {
		if _, _, err := m.packet.ReadFrom(nil); err != nil {
			break
		}
	}
	m.mu.Lock()
	m.stopLocked()
	m.mu.Unlock()
	close(m.done)
}

// one socket-owned writer bounds work even if the physical connection stalls.
// logical callers can retire without mutating the shared socket's deadlines;
// the socket owner closes the physical connection before joining this worker.
func (m *socketICEMux) writeLoop() {
	defer func() {
		for {
			select {
			case burst := <-m.writes:
				m.queuedWrites.Add(-int32(len(burst.requests)))
				for i := range burst.requests {
					burst.finish(i, iceSocketWriteResult{err: net.ErrClosed})
				}
				burst.ready <- struct{}{}
			default:
				close(m.writeDone)
				return
			}
		}
	}()
	for {
		select {
		case <-m.done:
			return
		case burst := <-m.writes:
			m.queuedWrites.Add(-int32(len(burst.requests)))
			if len(burst.requests) > 1 && m.batch != nil {
				m.batch.write(m, burst)
			} else {
				for i := range burst.requests {
					m.writeOne(burst, i)
				}
			}
			burst.ready <- struct{}{}
		}
	}
}

func (r *iceWriteBurst) check(requests []iceSocketWrite) error {
	if c := r.direct; c != nil {
		// a sibling can delay this burst, or a batch can leave a suffix for
		// individual writes. only check the bytes the socket still owns.
		if c.admit != nil {
			for i := range requests {
				if !c.allowed(requests[i].header, c.binding.role) {
					return ErrFrameDropped
				}
			}
		}
		if !c.endpoint.directWriteCurrent(r.revision, r.epoch, r.kind, r.whole) {
			return ErrFrameDropped
		}
	}
	// role and endpoint locks can delay admission past the socket deadline.
	select {
	case <-r.conn.done:
		return net.ErrClosed
	default:
	}
	if !time.Now().Before(r.expires) || r.conn.write.expired() {
		return os.ErrDeadlineExceeded
	}
	if r.conn.consent != nil && !r.conn.consent() {
		return ErrFrameDropped
	}
	return nil
}

func (m *socketICEMux) writeOne(burst *iceWriteBurst, i int) {
	request := &burst.requests[i]
	result := iceSocketWriteResult{err: burst.check(burst.requests[i : i+1])}
	if result.err == nil {
		result.n, result.err = m.packet.WriteTo(request.data, burst.addr)
	}
	burst.finish(i, result)
}

func (b *iceWriteBurst) finish(i int, result iceSocketWriteResult) {
	r := &b.requests[i]
	r.observeResult(result.n)
	if result.n == len(r.data) {
		r.buffer.submitted()
	}
	r.buffer.release()
	r.result = result
	b.completed.Store(int32(i + 1))
}

func (r *iceSocketWrite) observeResult(n int) {
	if r.observe != nil {
		r.event.Stage = SendDropped
		if n == len(r.data) {
			r.event.Stage = Submitted
		}
		r.observe(r.event)
		r.observe = nil
	}
}

func (c *icePacketConn) newBurst(remote netip.AddrPort, count int) *iceWriteBurst {
	var b *iceWriteBurst
	select {
	case b = <-c.mux.freeWrites:
	default:
		b = &iceWriteBurst{ready: make(chan struct{}, 1)}
	}
	if b.remote != remote {
		b.remote, b.addr = remote, net.UDPAddrFromAddrPort(remote)
	}
	if cap(b.requests) < count {
		b.requests = make([]iceSocketWrite, count)
	}
	b.requests = b.requests[:count]
	b.conn = c
	return b
}

func (c *icePacketConn) writeUntil(b []byte, remote netip.AddrPort, until time.Time) (int, error) {
	burst := c.newBurst(remote, 1)
	// a candidate can reuse its buffer as soon as its logical write returns.
	burst.requests[0].data = append([]byte(nil), b...)
	if err := c.submitWrites(burst, until); err != nil {
		burst.release()
		return 0, err
	}
	if err := burst.wait(); err != nil {
		return 0, err
	}
	result := burst.requests[0].result
	burst.release()
	return result.n, result.err
}

// producers serialize admission with close. the writer can only free capacity
// between the check and enqueue, so a reserved burst never waits for a slot.
func (c *icePacketConn) submitWrites(burst *iceWriteBurst, until time.Time) error {
	count := len(burst.requests)
	if burst.conn != c || count == 0 || count > directBurst {
		return ErrConfiguration
	}
	c.mux.writeMu.Lock()
	defer c.mux.writeMu.Unlock()
	if c.closed || c.mux.closed {
		return net.ErrClosed
	}
	if count > iceSocketQueue-int(c.mux.queuedWrites.Load()) {
		if c.consent != nil {
			return ErrFrameDropped
		}
		return ErrConfiguration
	}
	expires := time.Now().Add(iceSocketWriteWait)
	if !until.IsZero() && until.Before(expires) {
		expires = until
	}
	burst.expires = expires
	c.mux.queuedWrites.Add(int32(count))
	c.mux.writes <- burst
	return nil
}

func (b *iceWriteBurst) wait() error {
	c := b.conn
	for {
		select {
		case <-b.ready:
			return nil
		default:
		}
		at, changed := c.write.snapshot()
		if at.IsZero() || b.expires.Before(at) {
			at = b.expires
		}
		if b.timer == nil {
			b.timer = time.NewTimer(time.Until(at))
		} else {
			b.timer.Reset(time.Until(at))
		}
		select {
		case <-c.done:
			b.timer.Stop()
			return net.ErrClosed
		case <-b.ready:
			b.timer.Stop()
			return nil
		case <-changed:
			b.timer.Stop()
		case <-b.timer.C:
			return os.ErrDeadlineExceeded
		}
	}
}

// release only before submission or after the writer signals completion.
func (b *iceWriteBurst) release() {
	m := b.conn.mux
	b.conn = nil
	b.direct, b.revision = nil, carrierRevision{}
	b.completed.Store(0)
	clear(b.requests)
	select {
	case m.freeWrites <- b:
	default:
	}
}

func (m *socketICEMux) dispatch(b []byte, remote netip.AddrPort) {
	m.mu.Lock()
	depth, limit := 0, iceSocketQueue
	defer func() {
		m.mu.Unlock()
		yieldPacketBurst(depth, limit)
	}()
	if m.closed || len(b) > iceSocketPacketBytes {
		return
	}
	if stun.IsMessage(b) {
		message := &stun.Message{Raw: b}
		if message.Decode() != nil {
			return
		}
		var c *icePacketConn
		switch message.Type.Class {
		case stun.ClassRequest, stun.ClassIndication:
			username, err := message.Get(stun.AttrUsername)
			if err != nil {
				return
			}
			ufrag, _, ok := strings.Cut(string(username), ":")
			if !ok {
				return
			}
			// non-QUIC reads do not expose the destination interface. keep one
			// stable local candidate per agent/remote, so nomination requests and
			// their triggered checks reach the same candidate reader.
			if session := m.conns[ufrag]; session != nil {
				c = session.remotes[remote]
				if c == nil {
					// pion allocates peer-reflexive candidates before writing its reply.
					// authenticate and reserve a bounded source before handing it over;
					// forged checks cannot consume another agent's address budget.
					if len(session.remotes) >= tunnelv1.MaxConnectorPeerCandidates || message.Type != stun.BindingRequest || session.password == "" || stun.MessageIntegrity([]byte(session.password)).Check(message) != nil {
						return
					}
					c = session.candidateForFamily(remote)
					if c != nil {
						session.remotes[remote] = c
					}
				}
			}
		case stun.ClassSuccessResponse, stun.ClassErrorResponse:
			key := iceTransactionKey{message.TransactionID, remote}
			if tx, ok := m.transactions[key]; ok {
				if time.Now().Before(tx.expires) {
					c = tx.conn
				} else {
					delete(m.transactions, key)
				}
			}
		}
		if c != nil {
			depth, limit = c.enqueuePacketsLocked([][]byte{b}, remote)
		}
		return
	}
	if recipient, application := m.recipientLocked(b, remote); recipient != nil {
		depth, limit = recipient.enqueuePacketsLocked([][]byte{application}, remote)
	}
}

// require a unique recipient even for two agents using the same remote.
func (m *socketICEMux) recipientLocked(b []byte, remote netip.AddrPort) (*icePacketConn, []byte) {
	// nominated delivery also requires the exact source selected by pion.
	var recipient *icePacketConn
	var application []byte
	for _, session := range m.conns {
		c := session.remotes[remote]
		data := b
		if d := session.direct; d != nil {
			if d.remote != remote || d.conn.closed {
				continue
			}
			var ok bool
			data, ok = d.open(b)
			if !ok {
				continue
			}
			c = d.conn
		} else if c == nil || c.closed || c.acceptPacket != nil && !c.acceptPacket(b) {
			continue
		}
		if recipient != nil {
			return nil, nil
		}
		recipient, application = c, data
	}
	return recipient, application
}

func (s *iceSession) candidateForFamily(remote netip.AddrPort) *icePacketConn {
	var selected *icePacketConn
	for key, c := range s.conns {
		if iceFamily(key.local) != iceFamily(remote) {
			continue
		}
		if selected == nil || key.local.Compare(selected.key.local) < 0 || key.local == selected.key.local && key.url < selected.key.url {
			selected = c
		}
	}
	return selected
}

func (c *icePacketConn) enqueuePacketsLocked(frames [][]byte, remote netip.AddrPort) (int, int) {
	c.session.inputMu.Lock()
	defer c.session.inputMu.Unlock()
	if c.closed {
		return 0, iceSocketQueue
	}
	// nominated traffic counts against the total, not the smaller budget
	// shared by candidates. a queued data burst must not crowd out STUN
	// while there is still room in the session.
	used := c.session.queued
	if d := c.session.direct; d != nil && d.conn != c {
		used -= len(d.conn.queue)
	}
	before := len(c.queue)
	for _, b := range frames {
		if used >= cap(c.queue) || c.session.queued >= packetInput || len(b) > iceSocketPacketBytes {
			c.mux.queueDrops.Add(1)
			continue
		}
		packet := iceDatagrams.Get().(*iceDatagram)
		packet.size, packet.remote = copy(packet.data[:], b), remote
		c.queue = append(c.queue, packet)
		c.session.queued++
		used++
	}
	if before == 0 && len(c.queue) != 0 {
		c.notifyLocked()
	}
	return used, cap(c.queue)
}

func (c *icePacketConn) notifyLocked() {
	select {
	case c.ready <- struct{}{}:
	default:
	}
}

func (c *icePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.ReadFromAddrPort(b)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(addr), nil
}

// pion can pass candidate addresses by value on both sides of the shared mux.
var _ ice.AddrPortReaderWriter = (*icePacketConn)(nil)

func (c *icePacketConn) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	var packets [1]*iceDatagram
	if _, err := c.readPackets(packets[:]); err != nil {
		return 0, netip.AddrPort{}, err
	}
	packet := packets[0]
	defer packet.Release()
	if len(b) < packet.size {
		return 0, netip.AddrPort{}, io.ErrShortBuffer
	}
	return copy(b, packet.data[:packet.size]), packet.remote, nil
}

// take ownership of a ready prefix. the shared session budget covers all
// candidates. only a nominated endpoint can borrow more than one packet.
func (c *icePacketConn) readPackets(packets []*iceDatagram) (int, error) {
	for {
		// dequeue and account under one lock, including close. a blocked reader
		// cannot leave an unaccounted packet behind while its sibling is closed.
		c.session.inputMu.Lock()
		if c.closed {
			c.session.inputMu.Unlock()
			return 0, net.ErrClosed
		}
		if c.read.expired() {
			c.session.inputMu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if n := min(len(c.queue), len(packets)); n != 0 {
			copy(packets, c.queue[:n])
			left := copy(c.queue, c.queue[n:])
			clear(c.queue[left:])
			c.queue = c.queue[:left]
			c.session.queued -= n
			if len(c.queue) != 0 {
				c.notifyLocked()
			}
			c.session.inputMu.Unlock()
			return n, nil
		}
		timer, changed := c.read.wait()
		c.session.inputMu.Unlock()
		select {
		case <-c.done:
		case <-c.ready:
		case <-changed:
		case <-timer.C:
		}
		timer.Stop()
	}
}

func (c *icePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	remote, ok := iceRemote(addr)
	if !ok {
		return 0, ErrConfiguration
	}
	return c.WriteToAddrPort(b, remote)
}

func (c *icePacketConn) WriteToAddrPort(b []byte, remote netip.AddrPort) (int, error) {
	originalSize := len(b)
	if len(b) > iceSocketPacketBytes {
		return 0, io.ErrShortBuffer
	}
	if c.write.expired() {
		return 0, os.ErrDeadlineExceeded
	}
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if !remote.IsValid() || remote.Port() == 0 || remote.Addr().IsUnspecified() || remote.Addr().IsMulticast() {
		return 0, ErrConfiguration
	}
	m := c.mux
	m.mu.Lock()
	if c.closed || m.closed {
		m.mu.Unlock()
		return 0, net.ErrClosed
	}
	if stun.IsMessage(b) {
		message := &stun.Message{Raw: b}
		if message.Decode() != nil {
			m.mu.Unlock()
			return 0, ErrConfiguration
		}
		if c == m.discoveryConn && message.Type == stun.BindingRequest && len(b) < iceSocketSTUNBytes {
			var err error
			b, err = padSocketSTUN(message)
			if err != nil {
				m.mu.Unlock()
				return 0, err
			}
		}
		limit := tunnelv1.MaxConnectorPeerCandidates
		if c == m.discoveryConn {
			limit = iceSocketServers
		}
		if _, found := c.session.remotes[remote]; !found && len(c.session.remotes) >= limit {
			m.mu.Unlock()
			return 0, ErrConfiguration
		}
		if message.Type.Class == stun.ClassRequest {
			key := iceTransactionKey{message.TransactionID, remote}
			old, found := m.transactions[key]
			if found && old.conn != c {
				m.mu.Unlock()
				return 0, ErrConfiguration
			}
			slot := old.slot
			if !found {
				limit := iceSocketTransactions
				if c == m.discoveryConn {
					limit = iceSocketServers
				}
				session := c.session
				if len(session.transactions) < limit {
					slot = len(session.transactions)
					session.transactions = append(session.transactions, key)
				} else {
					// evict response dispatch only, never agents or peer associations.
					// pion owns retransmission and rejects unknown responses itself.
					slot = session.nextTransaction
					previous := session.transactions[slot]
					if tx, ok := m.transactions[previous]; ok && tx.conn.session == session && tx.slot == slot {
						delete(m.transactions, previous)
					}
					session.transactions[slot] = key
					session.nextTransaction = (session.nextTransaction + 1) % limit
				}
			}
			m.transactions[key] = iceTransaction{conn: c, expires: time.Now().Add(iceTransactionLifetime), slot: slot}
		}
		if c.session.remotes[remote] == nil {
			c.session.remotes[remote] = c
		}
	}
	m.mu.Unlock()
	n, err := c.writeUntil(b, remote, time.Time{})
	if err == nil && n != len(b) {
		return 0, io.ErrShortWrite
	}
	if err != nil {
		return 0, err
	}
	return originalSize, nil
}

// relay discovery requires a request at least as large as its bounded response.
// rebuild the public binding request so padding precedes a recomputed fingerprint.
func padSocketSTUN(request *stun.Message) ([]byte, error) {
	if request.Contains(stun.AttrMessageIntegrity) || request.Contains(stun.AttrMessageIntegritySHA256) {
		return nil, ErrConfiguration
	}
	setters := []stun.Setter{stun.NewTransactionIDSetter(request.TransactionID), stun.BindingRequest}
	for _, attr := range request.Attributes {
		if attr.Type != stun.AttrFingerprint {
			setters = append(setters, attr)
		}
	}
	// attribute headers and values are multiples of four on the wire.
	padding := iceSocketSTUNBytes - len(request.Raw) - 4
	setters = append(setters, stun.RawAttribute{Type: stun.AttrPadding, Value: make([]byte, padding)})
	if request.Contains(stun.AttrFingerprint) {
		setters = append(setters, stun.Fingerprint)
	}
	message, err := stun.Build(setters...)
	if err != nil {
		return nil, err
	}
	return message.Raw, nil
}

func (c *icePacketConn) LocalAddr() net.Addr { return c.mux.packet.LocalAddr() }

func (c *icePacketConn) Close() error {
	c.mux.mu.Lock()
	defer c.mux.mu.Unlock()
	c.mux.removeLocked(c)
	return nil
}

func (c *icePacketConn) SetReadDeadline(t time.Time) error  { c.read.set(t); return nil }
func (c *icePacketConn) SetWriteDeadline(t time.Time) error { c.write.set(t); return nil }
func (c *icePacketConn) SetDeadline(t time.Time) error      { c.read.set(t); c.write.set(t); return nil }

type icePacketRef struct {
	*icePacketConn
	once sync.Once
}

func (c *icePacketRef) Close() error {
	c.once.Do(func() {
		c.mux.mu.Lock()
		defer c.mux.mu.Unlock()
		c.refs--
		c.session.refs--
		if c.refs == 0 {
			c.mux.removeLocked(c.icePacketConn)
		}
	})
	return nil
}
