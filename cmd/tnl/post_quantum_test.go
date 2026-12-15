package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/httpclient"
)

func TestPublishPostQuantumFlagOverridesProjectDefault(t *testing.T) {
	for _, test := range []struct {
		name       string
		args       []string
		configured *bool
		want       *bool
	}{
		{"omitted", nil, nil, nil},
		{"flag", []string{"--require-post-quantum"}, nil, new(true)},
		{"config", nil, new(true), new(true)},
		{"config exception", nil, new(false), new(false)},
		{"explicit false", []string{"--require-post-quantum=false"}, new(true), new(false)},
		{"classical flag", []string{"--allow-classical-visitor-tls"}, new(true), new(false)},
		{"strict flag", []string{"--allow-classical-visitor-tls=false"}, new(false), new(true)},
		{"old strict flag", []string{"--require-post-quantum=true"}, new(false), new(true)},
		{"agree strict", []string{"--require-post-quantum=true", "--allow-classical-visitor-tls=false"}, new(false), new(true)},
		{"agree exception", []string{"--require-post-quantum=false", "--allow-classical-visitor-tls=true"}, new(true), new(false)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var flags cli
			parser := commandForTest(&flags, io.Discard)
			if _, err := parser(append([]string{"publish", "3000"}, test.args...)); err != nil {
				t.Fatal(err)
			}
			applyServiceConfiguration(&flags.Publish.tunnelFlags, config.Service{RequirePostQuantum: test.configured})
			got := publicOptions(flags.Publish).RequirePostQuantum
			if (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
				t.Fatalf("public HTTPS requirement = %v, want %v", got, test.want)
			}
			if err := flags.Publish.resolveVisitorTLSFlags(); err != nil {
				t.Fatal("resolved policy changed after applying project defaults", err)
			}
		})
	}
}

func TestVisitorTLSFlagsRejectContradictoryExplicitSettings(t *testing.T) {
	for _, args := range [][]string{
		{"--require-post-quantum", "--allow-classical-visitor-tls"},
		{"--allow-classical-visitor-tls", "--require-post-quantum"},
		{"--require-post-quantum=false", "--allow-classical-visitor-tls=false"},
		{"--allow-classical-visitor-tls=false", "--require-post-quantum=false"},
	} {
		var flags cli
		parse := commandForTest(&flags, io.Discard)
		_, err := parse(append([]string{"publish", "3000"}, args...))
		if reason, ok := failure.ReasonOf(err); !ok || reason != failure.InvalidTunnelFlags {
			t.Fatalf("%v: contradictory visitor flags were accepted: %v", args, err)
		}
	}
}

func TestRequirePostQuantumRemainsAcceptedAndDeprecated(t *testing.T) {
	var flags cli
	parse := commandForTest(&flags, io.Discard)
	cmd, err := parse([]string{"publish", "3000", "--require-post-quantum=false"})
	if err != nil {
		t.Fatal(err)
	}
	old := cmd.Flags().Lookup("require-post-quantum")
	if old == nil || !strings.Contains(old.Deprecated, "v0.2.0-rc.11") ||
		!strings.Contains(old.Deprecated, "--allow-classical-visitor-tls") ||
		flags.Publish.RequirePostQuantum == nil || *flags.Publish.RequirePostQuantum {
		t.Fatal("old visitor flag lost its deprecation or explicit false behavior")
	}
}

func TestClassicalControlTLSFlagOverridesEnvironmentAndIsOperationScoped(t *testing.T) {
	for _, test := range []struct {
		name, env string
		args      []string
		want      bool
	}{
		{"default", "", nil, false},
		{"flag", "", []string{"--allow-classical-control-tls"}, true},
		{"environment", "true", nil, true},
		{"explicit_false", "true", []string{"--allow-classical-control-tls=false"}, false},
		{"explicit_true", "false", []string{"--allow-classical-control-tls"}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TNL_ALLOW_CLASSICAL_CONTROL_TLS", test.env)
			if test.env == "" {
				if err := os.Unsetenv("TNL_ALLOW_CLASSICAL_CONTROL_TLS"); err != nil {
					t.Fatal(err)
				}
			}
			var flags cli
			parse := commandForTest(&flags, io.Discard)
			cmd, err := parse(append([]string{"version"}, test.args...))
			if err != nil {
				t.Fatal(err)
			}
			ctx := httpclient.WithClassicalControlTLS(t.Context(), true)
			cmd.SetContext(ctx)
			app := commandApp{flags: &flags, out: io.Discard, errOut: io.Discard}
			if err := app.execute(cmd, func(call commandCall) error {
				if got := httpclient.ClassicalControlTLSAllowed(call.ctx); got != test.want {
					t.Fatalf("classical control TLS=%v, want %v", got, test.want)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !httpclient.ClassicalControlTLSAllowed(ctx) {
				t.Fatal("command mutated its caller's TLS policy")
			}
		})
	}
}
