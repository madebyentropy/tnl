package invocation

import (
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
)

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
