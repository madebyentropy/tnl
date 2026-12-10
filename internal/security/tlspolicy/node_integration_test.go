//go:build !js

package tlspolicy_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/tlspolicy"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/visitorfixture"
)

func TestIntegrationPostQuantumNodeTLS(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	certificate := visitorfixture.Certificate(t, "localhost")
	for _, group := range []string{"X25519MLKEM768", "X25519"} {
		t.Run(group, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer connection.Close()
				stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
				defer stop()
				secured := tls.Server(connection, tlspolicy.RequirePostQuantum(&tls.Config{Certificates: []tls.Certificate{certificate}}))
				if err := secured.HandshakeContext(ctx); err != nil {
					done <- err
					return
				}
				state := secured.ConnectionState()
				if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || state.DidResume {
					done <- errors.New("Node handshake lost fresh hybrid key agreement")
					return
				}
				_, err = secured.Write([]byte("ok"))
				done <- err
			}()
			input, err := json.Marshal(map[string]string{
				"address": listener.Addr().String(), "group": group,
				"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
			})
			if err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(ctx, "node", "testdata/tls-client.ts")
			command.Stdin = bytes.NewReader(input)
			output, runErr := command.CombinedOutput()
			cancel()
			_ = listener.Close()
			serverErr := <-done
			if runErr != nil || (serverErr == nil) != (group == "X25519MLKEM768") {
				t.Fatalf("Node TLS qualification: process=%v server=%v output=%s", runErr, serverErr, output)
			}
			t.Logf("%s", bytes.TrimSpace(output))
		})
	}
}
