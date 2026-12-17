//go:build !js || !wasm

package deployment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestAppAuthorizerPinsInstallationAndSignedSelection(t *testing.T) {
	ctx := t.Context()
	host := Host{StateDir: filepath.Join(t.TempDir(), "state"), Name: "office"}
	files, err := host.files()
	if err != nil {
		t.Fatal(err)
	}
	key, err := hostKey(files, true)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := integrationproof.HostFingerprint(key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	const origin, ref = "https://control.example.test", "setup_0123456789abcdefghijkl"
	save := func(reference string) {
		t.Helper()
		pair, err := json.Marshal(HostPairing{
			Server: origin, Team: "acme", Name: host.Name, Fingerprint: fingerprint,
			Setup: controlv1.IntegrationReference{Reference: reference, SetupUrl: origin + "/setup/host/" + reference},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := files.Write("installation.json", pair); err != nil {
			t.Fatal(err)
		}
	}
	save(ref)
	signer, err := host.AppAuthorizer("acme/shop", "production")
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	app := controlv1.IntegrationAppSelection{Team: "acme", Project: "shop", Environment: "production"}
	registration := func(server string, selection *controlv1.IntegrationAppSelection, now time.Time) controlv1.IntegrationPublisherRequest {
		t.Helper()
		r, err := integrationproof.Registration(server, ref, "", selection, private, now)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	encode := func(r controlv1.IntegrationPublisherRequest) []byte {
		t.Helper()
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	now := time.Now()
	request := registration(origin, &app, now)
	data := encode(request)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if signed, err := signer.Authorize(canceled, data); !errors.Is(err, context.Canceled) || signed != nil {
		t.Fatal("signed a canceled request", err)
	}
	evidence, err := signer.Authorize(ctx, data)
	if err != nil || json.Unmarshal(evidence, &request.Evidence, json.RejectUnknownMembers(true)) != nil {
		t.Fatal("sign application registration", err)
	}
	resource := "host:" + strings.TrimPrefix(fingerprint, "sha256:")
	if _, _, err := integrationproof.VerifyHostPublisher(origin, request, public, resource, time.Now()); err != nil {
		t.Fatal(err)
	}
	other := app
	other.Environment = "staging"
	wrong := registration(origin, &other, now)
	tampered := wrong
	tampered.App = &app
	for name, invalid := range map[string][]byte{
		"already signed":   encode(request),
		"different app":    encode(wrong),
		"edited selection": encode(tampered),
		"socket publisher": encode(registration(origin, nil, now)),
		"other control":    encode(registration("https://elsewhere.example.test", &app, now)),
		"expired":          encode(registration(origin, &app, now.Add(-2*time.Minute))),
		"unknown field":    append([]byte(`{"unknown":true,`), data[1:]...),
		"duplicate field":  append([]byte(`{"reference":"`+ref+`",`), data[1:]...),
		"oversized":        append([]byte(strings.Repeat(" ", 16<<10)), data...),
	} {
		if signed, err := signer.Authorize(ctx, invalid); err == nil || signed != nil {
			t.Fatal("approved", name)
		}
	}
	save("setup_abcdefghijkl0123456789")
	if signed, err := signer.Authorize(ctx, data); !errors.Is(err, ErrHostConflict) || signed != nil {
		t.Fatal("used a replacement installation", err)
	}
	if err := host.Unpair(ctx); err != nil {
		t.Fatal(err)
	}
	if signed, err := signer.Authorize(ctx, data); !errors.Is(err, ErrHostMissing) || signed != nil {
		t.Fatal("renewed after unpair", err)
	}
}
