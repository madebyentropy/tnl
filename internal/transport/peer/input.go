package peer

import (
	"net"
	"os"
	"sync"
	"time"
)

type packetDestination struct {
	packetHandoff
	data []byte
	n    int
}

func (e *Endpoint) readInto(dst []packetDestination) (int, error) {
	var packets [directBurst]queuedPacket
	for {
		n, err := e.readReady(packets[:len(dst)])
		if err != nil {
			return 0, err
		}
		count := 0
		for i := 0; i < n && err == nil; {
			first := packets[i]
			end := i + 1
			for end < n && packets[end].direct == first.direct && packets[end].revision == first.revision {
				end++
			}
			var committed int
			committed, err = e.commitInput(dst[count:], packets[i:end])
			count += committed
			i = end
		}
		for _, packet := range packets[:n] {
			packet.release()
		}
		if count > 0 {
			return count, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

func (e *Endpoint) inputLock(direct bool) *sync.Mutex {
	if direct {
		return &e.mu
	}
	return &e.relayInput
}

// the copy or transfer commits input. lock one bounded run with the same
// carrier, in endpoint then slot order. suspension and replacement cannot
// split the run, but check time, consent and each packet's own epoch inside.
func (e *Endpoint) commitInput(dst []packetDestination, packets []queuedPacket) (int, error) {
	first := &packets[0]
	mu := e.inputLock(first.direct)
	mu.Lock()
	defer mu.Unlock()
	if slot := first.revision.slot; slot != nil {
		slot.mu.Lock()
		defer slot.mu.Unlock()
	}
	if !e.bindingActive || !first.revision.availableLocked() {
		return 0, nil
	}
	count := 0
	for i := range packets {
		packet := &packets[i]
		if e.bindingEpoch != packet.epoch || packet.direct && !e.directLiveLocked(time.Now(), packet.revision) {
			continue
		}
		if e.ctx.Err() != nil {
			return count, net.ErrClosed
		}
		if e.read.expired() {
			return count, os.ErrDeadlineExceeded
		}
		if !dst[count].take(packet) {
			dst[count].n = copy(dst[count].data, packet.data)
		}
		count++
	}
	return count, nil
}
