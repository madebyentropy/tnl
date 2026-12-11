package invocation

import (
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	targetplan "github.com/madebyentropy/tnl/internal/publisher/target"
	"github.com/madebyentropy/tnl/internal/security/targettrust"
)

func TestTargetPreflightDefersOnlyExistingIdentityPolicyDiscovery(t *testing.T) {
	target := httptest.NewUnstartedServer(nil)
	target.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	target.StartTLS()
	defer target.Close()
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})
	for _, test := range []struct {
		name     string
		existing bool
		explicit *bool
		wrong    bool
		deferred bool
	}{
		{name: "enrollment fails before consuming key"},
		{name: "existing identity may read saved policy", existing: true, deferred: true},
		{name: "explicit strict policy is final", existing: true, explicit: new(false)},
		{name: "certificate failures are final", existing: true, wrong: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := target.Certificate().DNSNames[0]
			address := target.URL
			if test.wrong {
				name = "wrong.target.example"
				hybrid := httptest.NewUnstartedServer(nil)
				hybrid.TLS = target.TLS.Clone()
				hybrid.TLS.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
				hybrid.StartTLS()
				defer hybrid.Close()
				address = hybrid.URL
			}
			declaration, err := targettrust.NewDeclaration(name, root)
			if err != nil {
				t.Fatal(err)
			}
			trust, err := declaration.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			plan := targetplan.TargetPlan{Protocol: config.ProtocolHTTP, Target: address, Trust: trust}
			err = preflightBeforeTargetPolicy(t.Context(), plan, PublicOptions{AllowClassicalTargetTLS: test.explicit}, test.existing)
			if (err == nil) != test.deferred {
				t.Fatal("preflight lost its early failure or existing-policy discovery boundary", err)
			}
			if test.deferred {
				if err := targetplan.PreflightPrivate(t.Context(), plan); err == nil {
					t.Fatal("deferring policy discovery granted a target exception")
				}
				plan.Security.AllowClassicalTLS = true
				if err := targetplan.PreflightPrivate(t.Context(), plan); err != nil {
					t.Fatal("approved saved policy did not permit verified compatibility", err)
				}
			}
		})
	}
}

func TestForegroundTargetExceptionsPreserveUnselectedPolicy(t *testing.T) {
	f := newForegroundFixture(t)
	plan := foregroundPlan()
	plan.Security = config.TargetSecurity{AllowPlaintext: true, AllowClassicalTLS: true}
	flags := PublicOptions{AllowPlaintextTarget: new(true), AllowClassicalTargetTLS: new(true)}
	_, saved, actual, err := prepareForegroundService(t.Context(), f.services, flags, resolvedVisitorAccess{}, plan)
	if err != nil || actual.Security != plan.Security || publisheridentity.TargetSecurity(saved.TargetSecurity) != plan.Security {
		t.Fatal("creation lost the explicit target exceptions", err)
	}
	_, saved, actual, err = prepareForegroundService(t.Context(), f.services, PublicOptions{}, resolvedVisitorAccess{}, foregroundPlan())
	if err != nil || actual.Security != plan.Security || publisheridentity.TargetSecurity(saved.TargetSecurity) != plan.Security || f.updates != 0 {
		t.Fatal("omitted flags changed saved target policy", err)
	}
	_, saved, actual, err = prepareForegroundService(t.Context(), f.services, PublicOptions{AllowPlaintextTarget: new(false)}, resolvedVisitorAccess{}, foregroundPlan())
	want := config.TargetSecurity{AllowClassicalTLS: true}
	if err != nil || actual.Security != want || publisheridentity.TargetSecurity(saved.TargetSecurity) != want ||
		publisheridentity.TargetSecurity(f.declaration.TargetSecurity) != want || f.updates != 1 {
		t.Fatal("revoking plaintext also changed the independent TLS exception", actual.Security, err)
	}
	_, saved, actual, err = prepareForegroundService(t.Context(), f.services, PublicOptions{AllowClassicalTargetTLS: new(false)}, resolvedVisitorAccess{}, foregroundPlan())
	if err != nil || actual.Security != (config.TargetSecurity{}) || saved.TargetSecurity != nil || f.updates != 2 {
		t.Fatal("explicit false did not restore strict target encryption", actual.Security, err)
	}
}

func TestTargetExceptionSelectionDoesNotInferPolicyFromTrust(t *testing.T) {
	strict := config.TargetSecurity{}
	plain := config.TargetSecurity{AllowPlaintext: true}
	classical := config.TargetSecurity{AllowClassicalTLS: true}
	for _, test := range []struct {
		flags PublicOptions
		saved config.TargetSecurity
		want  config.TargetSecurity
	}{
		{PublicOptions{}, plain, plain},
		{PublicOptions{AllowPlaintextTarget: new(false)}, plain, strict},
		{PublicOptions{AllowClassicalTargetTLS: new(false)}, plain, plain},
		{PublicOptions{AllowClassicalTargetTLS: new(true)}, strict, classical},
		{PublicOptions{TargetTLSName: "target.internal"}, strict, strict},
		{PublicOptions{TargetCAFile: "target.pem"}, strict, strict},
	} {
		if got := applyTargetSecurity(test.flags, test.saved); got != test.want {
			t.Fatal("target exception did not retain its explicit selection", got, test.want)
		}
	}
}
