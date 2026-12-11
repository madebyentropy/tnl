package stream

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/transport/targettransport"
)

func FuzzMySQLAuthentication(f *testing.F) {
	request := make([]byte, 36)
	request[0], request[3] = 32, 1
	binary.LittleEndian.PutUint32(request[4:], managedMySQLSSL|managedMySQLProtocol41)
	f.Add(nativeMySQLGreeting(), request, true)
	f.Add([]byte{}, []byte{}, false)
	f.Fuzz(func(t *testing.T, greeting, frontend []byte, targetTLS bool) {
		if len(greeting)+len(frontend) > 128<<10 {
			t.Skip()
		}
		client := &mysqlExchangeFixture{input: bytes.NewReader(frontend)}
		backend := &mysqlExchangeFixture{input: bytes.NewReader(greeting)}
		handshake, err := acceptMySQLTLS(client, backend, targetTLS)
		if backend.output.Len() != 0 {
			t.Fatal("TLS admission forwarded client credentials to the target")
		}
		if err != nil {
			if handshake != nil {
				t.Fatal("failed admission returned a handshake")
			}
			return
		}
		if len(handshake.request) != 36 || len(handshake.scramble) != 20 {
			t.Fatal("accepted handshake violated protocol bounds")
		}
		// a plaintext sha256_password target must never receive the TLS client's
		// clear password, even when the surrounding login packet is valid.
		login := bytes.Clone(handshake.request)
		login[3] = 2
		client.input = bytes.NewReader(login)
		handshake.plugin = "sha256_password"
		_, err = connectMySQLTarget(t.Context(), client, backend, handshake,
			targettransport.Transport{Protocol: config.ProtocolMySQL})
		if err == nil || backend.output.Len() != 0 {
			t.Fatal("plaintext target received sha256_password login")
		}
	})
}

func FuzzPostgresAuthentication(f *testing.F) {
	startup := binary.BigEndian.AppendUint32(nil, 8)
	startup = binary.BigEndian.AppendUint32(startup, 196608)
	accepted := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
	f.Add(startup, accepted)
	cancel := bytes.Clone(startup)
	binary.BigEndian.PutUint32(cancel[4:], 80877102)
	f.Add(cancel, accepted)
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, frontend, target []byte) {
		if len(frontend)+len(target) > 128<<10 {
			t.Skip()
		}
		client := &mysqlExchangeFixture{input: bytes.NewReader(frontend)}
		backend := &mysqlExchangeFixture{input: bytes.NewReader(target)}
		err := forwardPostgresAuthentication(client, backend)
		if len(frontend) >= 8 && binary.BigEndian.Uint32(frontend[:4]) >= 8 &&
			binary.BigEndian.Uint32(frontend[4:8]) == 80877102 && backend.output.Len() != 0 {
			t.Fatal("unbound PostgreSQL cancellation reached the target")
		}
		if err == nil {
			if len(frontend) < 8 || len(target) < 9 || backend.output.Len() < 8 {
				t.Fatal("authentication completed without a startup and target reply")
			}
		}
		if backend.output.Len() >= 8 {
			// startup parameters may contain arbitrary text. inspect only actual
			// authentication packets after the declared startup message.
			for remaining := backend.output.Bytes()[int(binary.BigEndian.Uint32(frontend[:4])):]; len(remaining) >= 5; {
				size := int(binary.BigEndian.Uint32(remaining[1:5])) + 1
				if size < 5 || size > len(remaining) {
					t.Fatal("forwarded malformed authentication packet")
				}
				if bytes.HasPrefix(remaining[5:size], []byte("SCRAM-SHA-256-PLUS\x00")) {
					t.Fatal("channel-bound proof crossed publisher TLS termination")
				}
				remaining = remaining[size:]
			}
		}
	})
}
