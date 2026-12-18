// the lab probes the same relay transports and certificate cache as a
// publisher without requesting a public certificate or registering a service.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"time"

	json "encoding/json/v2"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go"
	"github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	"github.com/madebyentropy/tnl/internal/client/state/s3certificates"
	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const hooks = "/aws/lambda-microvms/runtime/v1/"

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "health":
		if !healthy() {
			os.Exit(1)
		}
		return
	case len(os.Args) == 2 && os.Args[1] == "transport":
		if !transport(context.Background(), os.Getenv("CONTROL_URL")) {
			os.Exit(1)
		}
		return
	case os.Getenv("ECS_AGENT_URI") != "":
		if err := task(); err != nil {
			log.Fatal(err)
		}
		return
	}
	var started atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+hooks+"ready", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST "+hooks+"run", func(w http.ResponseWriter, r *http.Request) {
		var event struct {
			ID      string `json:"microvmId"`
			Payload string `json:"runHookPayload"`
		}
		var demand struct {
			Assignment string `json:"assignment_id"`
			Activation string `json:"activation_id"`
			ExpiresAt  int64  `json:"expires_at"`
		}
		if json.UnmarshalRead(io.LimitReader(r.Body, 8192), &event) != nil || event.ID == "" ||
			json.Unmarshal([]byte(event.Payload), &demand, json.RejectUnknownMembers(true)) != nil ||
			!opaqueid.Valid(demand.Assignment, opaqueid.IntegrationAssignmentPrefix) ||
			!opaqueid.Valid(demand.Activation, opaqueid.ActivationPrefix) ||
			demand.ExpiresAt <= time.Now().Unix() || !started.CompareAndSwap(false, true) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := identity(event.ID); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		go probe(context.Background(), demand.Assignment)
	})
	mux.HandleFunc("POST "+hooks+"terminate", func(http.ResponseWriter, *http.Request) { log.Print("terminating") })
	server := http.Server{Addr: ":9000", Handler: mux, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}

// never create a signing key or load execution credentials in the image.
func identity(runtime string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	log.Printf("run runtime=%s identity=%x", runtime, sha256.Sum256(pub))
	return nil
}

func probe(parent context.Context, assignment string) bool {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	server := os.Getenv("CONTROL_URL")
	ok := transport(ctx, server)
	if err := certificate(ctx, server, assignment); err != nil {
		var api smithy.APIError
		if errors.As(err, &api) {
			log.Printf("certificate=failed code=%s", api.ErrorCode())
		} else {
			log.Printf("certificate=failed error_type=%T", err)
		}
		return false
	}
	return ok
}

func transport(ctx context.Context, server string) bool {
	ctx = httpclient.WithClassicalControlTLS(ctx, os.Getenv("ALLOW_CLASSICAL_CONTROL_TLS") == "true")
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(state tls.ConnectionState, err error) {
			log.Printf("tls=%s group=%s", operatorlog.CauseClass(err), state.CurveID)
		},
	})
	client, err := control.New(server, nil, "")
	if err == nil {
		facts, err := client.Discovery(ctx)
		if err == nil && facts.RelayEntrypoints != nil {
			log.Printf("control=ok regions=%d", len(*facts.RelayEntrypoints))
			success := 0
			for i, r := range *facts.RelayEntrypoints {
				if i >= 2 {
					break
				}
				origin, err := naming.ParseInfrastructureOrigin(r.Url)
				if err != nil {
					continue
				}
				port := origin.Port()
				if port == "" {
					port = "443"
				}
				endpoint := muxsession.Endpoint{Address: net.JoinHostPort(origin.Hostname(), port), ServerName: origin.Hostname()}
				roots := &tls.Config{MinVersion: tls.VersionTLS13}
				quic := measure(ctx, i, "quic", endpoint, muxsession.OwnedQUICConnector{TLSConfig: roots})
				wss := measure(ctx, i, "wss", endpoint, muxsession.WebSocketConnector{TLSConfig: roots, Config: muxsession.WebSocketConfig{MaxIncomingStreams: 1}})
				if quic && wss {
					success++
				}
			}
			return success == 2
		} else if err != nil {
			var dns *net.DNSError
			var trust *tls.CertificateVerificationError
			var problem *control.ProblemError
			switch {
			case errors.As(err, &dns):
				log.Print("control=dns_failed")
			case errors.As(err, &trust):
				log.Print("control=trust_failed")
			case errors.As(err, &problem):
				log.Printf("control=http_failed status=%d", problem.Status)
			default:
				log.Printf("control=unavailable cause=%s code=%s", operatorlog.CauseClass(err), operatorlog.NativeCode(err))
			}
		} else {
			log.Print("control=no_relay_entrypoints")
		}
	} else {
		log.Print("control=invalid")
	}
	return false
}

func measure(ctx context.Context, index int, transport string, endpoint muxsession.Endpoint, connector muxsession.Connector) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	session, err := connector.Connect(ctx, endpoint)
	elapsed := time.Since(start)
	if err == nil {
		err = session.Close()
	}
	log.Printf("relay=%d transport=%s connected=%t duration=%s cause=%s", index, transport, err == nil, elapsed, operatorlog.CauseClass(err))
	return err == nil
}

func certificate(ctx context.Context, server, assignment string) error {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(os.Getenv("REGION")))
	if err != nil {
		return err
	}
	records, err := s3certificates.New(cfg, os.Getenv("CERTIFICATE_BUCKET"), "")
	if err != nil {
		return err
	}
	const host = "lab.example"
	cache, err := certificatestore.NewShared(records, server, "tm_0123456789abcdefghijkl", assignment, controlv1.CertificatePlan{
		CacheKey: host, Scope: host, Identifiers: []string{host}, ChallengeMethod: controlv1.Dns01,
	})
	if err != nil {
		return err
	}
	for range 5 {
		material, found, err := cache.Current(ctx, host)
		if err != nil {
			return err
		}
		if found {
			log.Printf("certificate=ok fingerprint=%x", sha256.Sum256(material.Certificate.Leaf.Raw))
			return nil
		}
		staged, found, err := cache.Staged(ctx, host)
		if err != nil {
			return err
		}
		if !found {
			pending, err := cache.Pending(ctx, host)
			if errors.Is(err, certificatestore.ErrRecordChanged) {
				continue
			}
			if err != nil {
				return err
			}
			now := time.Now()
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &pending.Key.PublicKey, pending.Key)
			if err != nil {
				return err
			}
			staged, err = cache.Stage(ctx, host, pending, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), now.Add(time.Hour), "iss_0123456789abcdefghijkl")
			if errors.Is(err, certificatestore.ErrRecordChanged) {
				continue
			}
			if err != nil {
				return err
			}
		}
		err = cache.Promote(ctx, host, staged.IssuanceID)
		if err != nil && !errors.Is(err, certificatestore.ErrRecordChanged) {
			return err
		}
	}
	return errors.New("certificate contention")
}
