package visitortoken

import (
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
)

func FuzzVisitorTokenVerification(f *testing.F) {
	now := time.Unix(1_800_000_000, 0).UTC()
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32)))
	permission := Permission{Scope: visitorscope.Scope{Kind: visitorscope.Service, ID: "svc_" + strings.Repeat("A", 22)}, Hostname: "preview.example.test", Port: 443, VisitorPolicyRevision: 1,
		Subject: Browser{IdentityID: "ident_" + strings.Repeat("A", 22), SessionID: "cs_" + strings.Repeat("B", 22)}, ExpiresAt: now.Add(time.Minute)}
	view := View{Issuer: "https://control.example.test", Scope: permission.Scope, Hostname: permission.Hostname, Port: permission.Port, VisitorPolicyRevision: 1,
		ObservedAt: now, ValidUntil: now.Add(PolicyLifetime)}.WithVerificationKeys(map[string]ed25519.PublicKey{"test-key": private.Public().(ed25519.PublicKey)})
	token, err := Sign(view.Issuer, "test-key", private, permission, now)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{"", token.Reveal(), strings.Repeat("A", 43), "e30.e30.e30", strings.Repeat("A", MaxTokenBytes+1)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		_, err := VerifyBearer(Token(raw), view, now)
		if len(raw) > MaxTokenBytes && !errors.Is(err, ErrToken) {
			t.Fatal("oversized credential escaped the token bound")
		}
	})
}

func FuzzSignedVisitorClaims(f *testing.F) {
	now := time.Unix(1_800_000_000, 0).UTC()
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32)))
	scope := visitorscope.Scope{Kind: visitorscope.Service, ID: "svc_" + strings.Repeat("A", 22)}
	view := View{Issuer: "https://control.example.test", Scope: scope, Hostname: "preview.example.test", Port: 443,
		VisitorPolicyRevision: 7, ObservedAt: now, ValidUntil: now.Add(PolicyLifetime)}.
		WithVerificationKeys(map[string]ed25519.PublicKey{"key": private.Public().(ed25519.PublicKey)})
	digest, err := KeyDigest(private.Public())
	if err != nil {
		f.Fatal(err)
	}
	device := Device{IdentityID: "ident_" + strings.Repeat("A", 22), SessionID: "cs_" + strings.Repeat("B", 22),
		DeviceID: "vdev_" + strings.Repeat("D", 22), KeySHA256: digest}
	workload := Workload{SessionID: "wls_" + strings.Repeat("W", 22), KeySHA256: digest}
	registered := RegisteredKey{GrantID: opaqueid.PublisherGrantPrefix + strings.Repeat("G", 22), KeyID: opaqueid.PublisherIdentityKeyPrefix + strings.Repeat("K", 22), KeySHA256: digest}
	view = view.WithWorkloadLeases(map[string]WorkloadLease{workload.SessionID: {KeySHA256: digest, ExpiresAt: now.Add(time.Minute)}}).
		WithRegisteredKeyLeases(map[string]RegisteredKeyLease{registered.AuthorityID(): {KeySHA256: digest, ExpiresAt: now.Add(time.Minute)}})
	for _, subject := range []Subject{
		Browser{IdentityID: device.IdentityID, SessionID: device.SessionID},
		Share{ShareID: "shr_" + strings.Repeat("S", 22)},
		Grant{GrantID: "shg_" + strings.Repeat("G", 22), Kind: "share"},
		device, workload, registered, Certificate{Serial: "ab", KeySHA256: digest, Source: device},
	} {
		visitor, err := encodeSubject(subject)
		if err != nil {
			f.Fatal(err)
		}
		payload, err := json.Marshal(claims{ID: base64.RawURLEncoding.EncodeToString(make([]byte, 16)), Version: 1,
			Issuer: view.Issuer, Scope: scope, Hostname: view.Hostname, Port: view.Port, Revision: 7,
			Issued: now.Unix(), Expires: now.Add(time.Minute).Unix(), Subject: visitor})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(payload, uint8(0), int64(0))
	}
	f.Add([]byte(`{"version":1,"version":1}`), uint8(0), int64(0))
	f.Fuzz(func(t *testing.T, payload []byte, change uint8, elapsed int64) {
		if len(payload) > MaxTokenBytes {
			t.Skip()
		}
		// unlike raw-token mutation, these bytes pass the signature fence.
		token, err := signPayload(Type, "key", private, payload)
		if err != nil {
			return
		}
		current := view
		switch change % 7 {
		case 1:
			current.Hostname = "other.example.test"
		case 2:
			current.Scope.ID = "svc_" + strings.Repeat("Z", 22)
		case 3:
			current.Port = 0
		case 4:
			current.VisitorPolicyRevision++
		case 5:
			current.ValidUntil = now
		case 6:
			current = current.WithVerificationKeys(nil)
		}
		at := now.Add(time.Duration(elapsed%600) * time.Second)
		permission, verifiedErr := verify(token, current, at)
		bearer, bearerErr := VerifyBearer(token, current, at)
		if verifiedErr == nil {
			if permission.Scope != current.Scope || permission.Hostname != current.Hostname || permission.Port != current.Port ||
				permission.VisitorPolicyRevision != current.VisitorPolicyRevision || !permission.ExpiresAt.After(at) ||
				at.Before(current.ObservedAt) || !at.Before(current.ValidUntil) {
				t.Fatal("signed claims crossed current authority or expiration")
			}
			encoded, err := encodeSubject(permission.Subject)
			if err != nil {
				t.Fatal("verified subject cannot be encoded", err)
			}
			decoded, err := decodeSubject(encoded)
			if err != nil || decoded != permission.Subject {
				t.Fatal("verified subject changed across roundtrip", err)
			}
			isBearer := false
			switch permission.Subject.(type) {
			case Browser, Share, Grant:
				isBearer = true
			}
			if (bearerErr == nil) != isBearer {
				t.Fatal("possession-bound credential was treated as a bearer")
			}
		} else if bearerErr == nil {
			t.Fatal("bearer admission bypassed claim verification")
		}
		if bearerErr == nil && (!bearer.Valid() || CheckCurrent(bearer, current, at) != nil) {
			t.Fatal("bearer verification returned unusable evidence")
		}
		if _, err := VerifyCertificate(token, current, tls.ConnectionState{}, at); err == nil {
			t.Fatal("certificate admission bypassed TLS possession")
		}
	})
}
