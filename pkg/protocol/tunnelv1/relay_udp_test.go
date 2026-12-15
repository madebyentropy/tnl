package tunnelv1

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func relayRecords(t *testing.T, server bool) (*RelayWriter, *RelayReader) {
	t.Helper()
	var material [RelayKeyBytes]byte
	for i := range material {
		material[i] = byte(i + 1)
	}
	_, writer, reader, err := NewRelayRecords(material[:], server)
	if err != nil {
		t.Fatal(err)
	}
	return writer, reader
}

func sealRelay(t *testing.T, writer *RelayWriter, payload []byte) []byte {
	t.Helper()
	wire, err := writer.Seal(make([]byte, MaxRelayUDPBytes), payload)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestRelayUDPDirectionalKeysAndAuthenticatedHeader(t *testing.T) {
	client, fromServer := relayRecords(t, false)
	server, fromClient := relayRecords(t, true)
	payload := bytes.Repeat([]byte{71}, MaxWholeRelayBytes)
	up, down := sealRelay(t, client, payload), sealRelay(t, server, payload)
	if bytes.Equal(up, down) || bytes.Contains(up, payload) || len(up) != MaxRelayUDPBytes {
		t.Fatal("directions shared ciphertext or lost record protection")
	}
	if _, err := fromServer.Open(up); err == nil {
		t.Fatal("accepted a reflected record")
	}
	_, _, other, err := NewRelayRecords(bytes.Repeat([]byte{9}, RelayKeyBytes), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(up); err == nil {
		t.Fatal("accepted a different session")
	}
	for _, index := range []int{0, len(relayPrefix), relayNumber, relayHeader - 1, relayHeader, len(up) - 1} {
		bad := bytes.Clone(up)
		bad[index] ^= 2
		if _, err := fromClient.Open(bad); err == nil {
			t.Fatal("accepted modified byte", index)
		}
	}
	for _, bad := range [][]byte{nil, up[:relayHeader], up[:len(up)-1], append(bytes.Clone(up), 0)} {
		if _, err := fromClient.Open(bad); err == nil {
			t.Fatal("accepted invalid length", len(bad))
		}
	}
	for reader, wire := range map[*RelayReader][]byte{fromClient: up, fromServer: down} {
		if got, err := reader.Open(wire); err != nil || !bytes.Equal(got, payload) {
			t.Fatal("lost valid record after rejection", err)
		}
		if _, err := reader.Open(wire); err == nil {
			t.Fatal("accepted duplicate")
		}
	}
}

func TestRelayUDPRotationReorderingAndExhaustion(t *testing.T) {
	writer, _ := relayRecords(t, false)
	_, reader := relayRecords(t, true)
	writer.next = relayEpochPackets - 2
	packet := func() []byte { return sealRelay(t, writer, []byte("fragment")) }
	old, left, right := packet(), packet(), packet()
	if bytes.Equal(left, right) || binary.BigEndian.Uint64(right[relayNumber:]) != relayEpochPackets {
		t.Fatal("packet number reset at rotation")
	}
	forged := bytes.Clone(right)
	forged[len(forged)-1] ^= 1
	if _, err := reader.Open(forged); err == nil || reader.highest != 0 || reader.epoch != 0 {
		t.Fatal("failed authentication advanced state")
	}
	for _, wire := range [][]byte{right, left} {
		if _, err := reader.Open(wire); err != nil {
			t.Fatal("lost reordered record across epoch", err)
		}
	}
	if _, err := reader.Open(left); err == nil || reader.epoch != 1 {
		t.Fatal("old epoch replay or rollback")
	}
	writer.next = relayEpochPackets + uint64(len(reader.seen)) - 2
	if _, err := reader.Open(packet()); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Open(old); err == nil {
		t.Fatal("accepted unseen record outside replay window")
	}
	writer.next = relayPacketLimit - 1
	_ = packet()
	if _, err := writer.Seal(make([]byte, MaxRelayUDPBytes), []byte("wrap")); err == nil {
		t.Fatal("packet limit allowed key reuse")
	}
}
