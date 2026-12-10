package main

import (
	"io"
	"os"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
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
		{"explicit false", []string{"--require-post-quantum=false"}, new(true), new(false)},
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
		})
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
