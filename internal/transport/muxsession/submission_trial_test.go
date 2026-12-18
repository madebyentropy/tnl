//go:build tnlquicfeedback && tnlquicbatch

package muxsession

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/synctest"

	quic "github.com/quic-go/quic-go"
)

func TestNetworkSubmission(t *testing.T) {
	if !SubmissionTrial() {
		t.Skip("requires -tnl-quic-submission")
	}
	var q networkSubmissions
	var a, b streamSubmissions
	var r [5]quic.PacketSubmission
	for i := range r {
		r[i].Start(quic.PacketPath{Slot: 1, Revision: 7}, 1)
	}
	check := func(i int, n int) {
		t.Helper()
		_, got, at := r[i].Result()
		if at.IsZero() != (n < 0) || int(got) != max(n, 0) {
			t.Fatalf("receipt %d: %d at %v, want %d", i, got, at, n)
		}
	}
	frame := func(id uint32, size, accepted int) {
		p := make([]byte, yamuxHeaderBytes+size)
		binary.BigEndian.PutUint32(p[4:], id)
		binary.BigEndian.PutUint32(p[8:], uint32(size))
		q.complete(p, yamuxHeaderBytes+accepted)
	}
	accept := func(p []byte) (int, error) { return len(p), nil }
	// the introduction may still be queued on the first tracked write.
	_, _ = a.write(&q, 1, make([]byte, 4), nil, accept)
	_, _ = a.write(&q, 1, make([]byte, 15), []RecordSubmission{{5, 1, &r[0]}, {10, 2, &r[1]}, {15, 3, &r[2]}}, accept)
	_, _ = b.write(&q, 3, make([]byte, 10), []RecordSubmission{{5, 4, &r[3]}, {10, 5, &r[4]}}, func([]byte) (int, error) {
		frame(3, 5, 5)
		check(3, 4)
		check(4, -1)
		return 6, io.ErrShortWrite
	})
	check(4, 0)
	frame(3, 1, 1)
	if q.active[3] != nil {
		t.Fatal("retained a drained stream")
	}
	frame(1, 4, 4)
	frame(1, 3, 3)
	check(0, -1)
	frame(1, 12, 7)
	check(0, 1)
	check(1, 2)
	check(2, -1)
	q.close()
	check(2, 0)
	if len(q.active) != 0 {
		t.Fatal("retained closed streams")
	}
}

func TestNetworkSubmissionJoinsYamux(t *testing.T) {
	if !SubmissionTrial() {
		t.Skip("requires -tnl-quic-submission")
	}
	synctest.Test(t, func(t *testing.T) {
		left, right := net.Pipe()
		defer right.Close()
		session, err := newYamuxSession(left, true, 16)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		s, err := session.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var r [2]quic.PacketSubmission
		for i := range r {
			r[i].Start(quic.PacketPath{}, 1)
			if n, err := WriteRecords(s, []byte("record"), []RecordSubmission{{6, 1, &r[i]}}); err != nil || n != 6 {
				t.Fatal(n, err)
			}
		}
		synctest.Wait()
		if _, _, at := r[0].Result(); !at.IsZero() {
			t.Fatal("stream queue reported physical submission")
		}
		// allow exactly the first data frame through the network writer.
		var frame [64]byte
		for {
			n, err := right.Read(frame[:])
			if err != nil {
				t.Fatal(err)
			}
			if n > yamuxHeaderBytes && frame[1] == yamuxReceiptData {
				break
			}
		}
		synctest.Wait()
		if _, n, at := r[0].Result(); n != 1 || at.IsZero() {
			t.Fatal("missing physical prefix", n, at)
		}
		if _, _, at := r[1].Result(); !at.IsZero() {
			t.Fatal("reported a blocked write")
		}
		_ = session.Close()
		if _, n, at := r[1].Result(); n != 0 || at.IsZero() {
			t.Fatal("unsettled suffix", n, at)
		}
	})
}
