package service

import (
	"crypto/tls"
	"errors"
	"reflect"
	"testing"

	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDatabaseConnectorHostnameRequiresApprovedWildcard(t *testing.T) {
	cfg, control := lifecycleFixture(t)
	approved, err := control.GetPublisherService(t.Context(), cfg.ServiceID, "")
	if err != nil {
		t.Fatal(err)
	}
	const hostname = "orders.production.shop.example.test"
	preparation := control.prep
	approved.Endpoint.Hostname, preparation.Hostname = hostname, hostname
	for _, protocol := range []controlv1.ServiceProtocol{controlv1.Postgres, controlv1.Mysql, controlv1.Tcp} {
		approved.Protocol = protocol
		for _, identifier := range []string{hostname, "*.production.shop.example.test"} {
			preparation.CertificatePlan.Identifiers = []string{identifier}
			prepared, err := newManagedPrepared(preparation, approved, cfg)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if identifier != hostname && protocol != controlv1.Tcp {
				want = "127-" + hostname
			}
			if prepared.connectorHostname != want || prepared.managedHostname != hostname {
				t.Fatal(protocol, identifier, prepared.connectorHostname)
			}
		}
	}
}

func TestServiceVisitorTLSUsesTheCapturedRequirement(t *testing.T) {
	for _, required := range []bool{false, true} {
		name := "explicit classical exception"
		if required {
			name = "post-quantum"
		}
		t.Run(name, func(t *testing.T) {
			cfg, control := lifecycleFixture(t)
			approved, err := control.GetPublisherService(t.Context(), cfg.ServiceID, "")
			if err != nil {
				t.Fatal(err)
			}
			preparation := control.prep
			approved.RequirePostQuantum, preparation.RequirePostQuantum = required, required
			prepared, err := newManagedPrepared(preparation, approved, cfg)
			if err != nil {
				t.Fatal(err)
			}
			visitorTLS := prepared.visitorTLS
			if visitorTLS == nil || visitorTLS.GetCertificate == nil {
				t.Fatal("service lost its managed visitor certificate")
			}
			if required {
				if visitorTLS.MinVersion != tls.VersionTLS13 || !reflect.DeepEqual(visitorTLS.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
					t.Fatal("service did not enforce the approved visitor TLS requirement")
				}
			} else if visitorTLS.MinVersion != tls.VersionTLS13 || visitorTLS.MaxVersion != tls.VersionTLS13 ||
				!reflect.DeepEqual(visitorTLS.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}) {
				t.Fatal("classical exception lost TLS 1.3 or hybrid preference")
			}
			prepared.Preparation.RequirePostQuantum = !required
			if prepared.visitorTLS != visitorTLS || prepared.managedTargetTLS != nil {
				t.Fatal("wire mutation changed captured visitor TLS or enabled target TLS")
			}
		})
	}
}

func TestServiceVisitorTLSRejectsAChangedPreparation(t *testing.T) {
	cfg, control := lifecycleFixture(t)
	approved, err := control.GetPublisherService(t.Context(), cfg.ServiceID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []bool{false, true} {
		preparation := control.prep
		approved.RequirePostQuantum, preparation.RequirePostQuantum = required, !required
		if _, err := newManagedPrepared(preparation, approved, cfg); !errors.Is(err, ErrPrivateStream) {
			t.Fatal("service accepted a different visitor TLS requirement", err)
		}
	}
}
