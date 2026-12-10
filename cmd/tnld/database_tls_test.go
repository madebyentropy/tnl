package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
)

func TestDatabaseTransportReportingPreservesCauseAndRetryPolicy(t *testing.T) {
	for _, tc := range []struct {
		code   string
		cause  error
		reason failure.Reason
		retry  failure.Retry
	}{
		{"remote_plaintext_forbidden", errors.New("private connection URL"), failure.ServerDatabaseTLSRejected, failure.RetryAfterChange},
		{"tls_handshake_failed", x509.UnknownAuthorityError{}, failure.ServerDatabaseTLSRejected, failure.RetryAfterChange},
		{"tls_handshake_failed", &net.OpError{Op: "read", Net: "tcp", Err: &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}}, failure.DatabaseUnavailable, failure.RetryLater},
		{"tls_handshake_failed", &net.OpError{Op: "remote error", Net: "tcp", Err: tls.AlertError(40)}, failure.ServerDatabaseTLSRejected, failure.RetryAfterChange},
		{"tls_handshake_failed", context.Canceled, failure.DatabaseUnavailable, failure.RetryLater},
	} {
		for _, operation := range []failure.Operation{"migrate", "serve"} {
			original := &controlstate.DatabaseTransportError{Code: tc.code, Err: tc.cause}
			err := classifyDatabaseTransport(operation, original)
			reason, definition, ok := failure.Describe(err)
			if !ok || reason != tc.reason || definition.Retry != tc.retry || !errors.Is(err, original) || !errors.Is(err, tc.cause) {
				t.Fatal("database transport lost classification, retry, or cause identity", err)
			}
			typed, _ := failure.Of(err)
			wantSetting := failure.SettingDatabaseURL
			if operation == "migrate" {
				wantSetting = failure.SettingDatabaseDirectURL
			}
			if typed.Setting() != wantSetting {
				t.Fatal("database failure named the wrong connection setting")
			}
			var output bytes.Buffer
			writeTerminalError(&output, err)
			if strings.Contains(output.String(), "private") {
				t.Fatal("database reporting exposed cause text", output.String())
			}
		}
	}
	sentinel := errors.New("unrelated failure")
	if classifyDatabaseTransport("serve", sentinel) != sentinel {
		t.Fatal("database boundary reclassified another owner's failure")
	}
}

func TestMigrateClassicalDatabaseTLSDefaultsAndPrecedence(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "strict", true: "compatibility"}[enabled], func(t *testing.T) {
			t.Setenv("TNLD_DATABASE_DIRECT_URL", "postgres://user:private-password@database.example/tnl?sslmode=disable")
			var flags tnldCLI
			root := newServerCommand(&flags, new(bytes.Buffer))
			root.SetArgs([]string{"migrate"})
			err := root.ExecuteContext(t.Context())
			if reason, _, _ := failure.Describe(err); reason != failure.ServerDatabaseTLSRejected || flags.Migrate.AllowClassicalDatabaseTLS {
				t.Fatal("migrate lost its strict default or permitted remote plaintext", err)
			}
			t.Setenv("TNLD_ALLOW_CLASSICAL_DATABASE_TLS", "true")
			flags = tnldCLI{}
			root = newServerCommand(&flags, new(bytes.Buffer))
			args := []string{"migrate"}
			if !enabled {
				args = append(args, "--allow-classical-database-tls=false")
			}
			root.SetArgs(args)
			err = root.ExecuteContext(t.Context())
			if reason, _, _ := failure.Describe(err); reason != failure.ServerDatabaseTLSRejected || flags.Migrate.AllowClassicalDatabaseTLS != enabled {
				t.Fatal("migrate lost flag/environment precedence or permitted plaintext", err)
			}
		})
	}
}
