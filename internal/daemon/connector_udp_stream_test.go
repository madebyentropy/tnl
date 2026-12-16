package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/benchworkload"
)

func startConnectorUDPStreamTargetAt(t *testing.T, owner *runtimeTopology, address string, echo bool) string {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	serveConnectorStreamTarget(t, owner, listener.Accept, func() { _ = listener.Close() }, echo)
	return listener.Addr().String()
}

func serveConnectorStreamTarget(t *testing.T, owner *runtimeTopology, accept func() (net.Conn, error), stop func(), echo bool) {
	var workers sync.WaitGroup
	var mu sync.Mutex
	active := make(map[net.Conn]struct{})
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		for {
			connection, err := accept()
			if err != nil {
				return
			}
			mu.Lock()
			active[connection] = struct{}{}
			mu.Unlock()
			workers.Go(func() {
				defer connection.Close()
				defer func() { mu.Lock(); delete(active, connection); mu.Unlock() }()
				_ = connection.SetDeadline(time.Now().Add(2 * time.Minute))
				var header [9]byte
				n, err := io.ReadFull(connection, header[:])
				if n == 0 && err == io.EOF {
					// publisher target-health checks open and close TCP without
					// application bytes. measured connections require a full reply.
					return
				}
				if err != nil {
					t.Error("stream target header", err)
					return
				}
				// the bounded TCP echo length starts with zero, distinct from
				// a stream direction. give the echo reader all nine bytes.
				if echo && header[0] == 0 {
					benchworkload.EchoTCPFrames(io.MultiReader(bytes.NewReader(header[:]), connection), connection)
					return
				}
				if echo && header[0] == 'r' {
					// require the same target socket and exactly one exchange
					// before loss, during fallback, and after recovery.
					id := binary.BigEndian.Uint64(header[1:])
					for phase := range byte(3) {
						if phase != 0 {
							if _, err := io.ReadFull(connection, header[:]); err != nil {
								t.Error("retained echo", err)
								return
							}
						}
						if header[0] != 'r'+phase || binary.BigEndian.Uint64(header[1:]) != id {
							t.Error("replayed or replaced retained echo")
							return
						}
						if _, err := connection.Write(header[:]); err != nil {
							t.Error(err)
							return
						}
					}
					if n, err := connection.Read(header[:]); n != 0 || err != io.EOF {
						t.Error("retained echo final bytes", n, err)
					}
					return
				}
				if echo && header[0] == 'w' {
					// prove remote admission and target setup before timing a stream.
					if _, err := connection.Write(header[:]); err != nil {
						t.Error(err)
						return
					}
					if _, err := io.ReadFull(connection, header[:]); err != nil {
						t.Error("prepared stream header", err)
						return
					}
					_ = connection.SetDeadline(time.Now().Add(2 * time.Minute))
				}
				direction, count := header[0], int64(binary.BigEndian.Uint64(header[1:]))
				if count < 1 || count > 1<<30 || direction != 'u' && direction != 'd' && direction != 'b' {
					t.Error("invalid stream target request")
					return
				}
				sent := make(chan error, 1)
				go func() {
					var err error
					if direction != 'u' {
						_, err = io.CopyN(connection, &connectorUDPStreamSource{}, count)
					}
					sent <- err
				}()
				digest := sha256.New()
				var readErr error
				if direction != 'd' {
					_, readErr = io.CopyN(digest, connection, count)
				}
				var tail [1]byte
				n, endErr := connection.Read(tail[:])
				writeErr := <-sent
				if readErr != nil || writeErr != nil || n != 0 || endErr != io.EOF {
					t.Errorf("stream target bytes: read=%v write=%v end=%d/%v", readErr, writeErr, n, endErr)
					return
				}
				if _, err := connection.Write(digest.Sum(nil)); err != nil {
					t.Error("stream target final digest", err)
				}
			})
		}
	}()
	owner.cleanupResource(t, func() {
		stop()
		<-accepted
		mu.Lock()
		for connection := range active {
			_ = connection.Close()
		}
		mu.Unlock()
		workers.Wait()
	})
}

// avoid io.Copy's TCP splice fast path so direct TCP includes the same userspace
// copy and digest work as the connector path.
type connectorUDPStreamSource struct{ next byte }

func (s *connectorUDPStreamSource) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = s.next
		s.next++
	}
	return len(buffer), nil
}

func connectorUDPStreamExchange(connection net.Conn, direction byte, count int64) (int64, error) {
	writer, ok := connection.(interface{ CloseWrite() error })
	if !ok {
		return 0, errors.New("stream does not support a write half-close")
	}
	_ = connection.SetDeadline(time.Now().Add(2 * time.Minute))
	var header [9]byte
	header[0] = direction
	binary.BigEndian.PutUint64(header[1:], uint64(count))
	if _, err := connection.Write(header[:]); err != nil {
		return 0, err
	}
	written := make(chan error, 1)
	sentDigest := sha256.New()
	go func() {
		var err error
		if direction != 'd' {
			_, err = io.CopyN(io.MultiWriter(connection, sentDigest), &connectorUDPStreamSource{}, count)
		}
		written <- errors.Join(err, writer.CloseWrite())
	}()
	receivedDigest := sha256.New()
	if direction != 'u' {
		if _, err := io.CopyN(receivedDigest, connection, count); err != nil {
			_ = connection.Close()
			<-written
			return 0, err
		}
		// hash the same deterministic source without retaining the payload
		// or replacing real socket traffic.
		expected := sha256.New()
		_, _ = io.CopyN(expected, &connectorUDPStreamSource{}, count)
		if !bytes.Equal(receivedDigest.Sum(nil), expected.Sum(nil)) {
			_ = connection.Close()
			<-written
			return 0, fmt.Errorf("stream download changed application bytes")
		}
	}
	if err := <-written; err != nil {
		return 0, err
	}
	var reply [sha256.Size]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil {
		return 0, err
	}
	if !bytes.Equal(reply[:], sentDigest.Sum(nil)) {
		return 0, fmt.Errorf("stream upload changed application bytes")
	}
	var tail [1]byte
	if n, err := connection.Read(tail[:]); n != 0 || err != io.EOF {
		return 0, fmt.Errorf("stream final bytes: %d/%v", n, err)
	}
	if direction == 'b' {
		count *= 2
	}
	return count, nil
}
