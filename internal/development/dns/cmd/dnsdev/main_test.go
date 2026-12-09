package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/madebyentropy/tnl/internal/control/dns"
	dnswire "github.com/miekg/dns"
)

func TestLocalProviderMatchesRoute53WireAndOwnedCleanup(t *testing.T) {
	f := newFixture("routes.example.test.", "127.0.0.1")
	server := httptest.NewServer(http.HandlerFunc(f.route53))
	defer server.Close()
	api := route53.NewFromConfig(aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("tnl-local-only", "fixture-only", ""), HTTPClient: server.Client()}, func(options *route53.Options) { options.BaseEndpoint = aws.String(server.URL) })
	provider, err := dns.NewRoute53Provider(api)
	if err != nil {
		t.Fatal(err)
	}
	challenge := dns.ChallengeRecord{ZoneID: "local", ZoneDomain: "routes.example.test", RecordName: "_acme-challenge.app.routes.example.test", DesiredOwnedValues: []string{"owned-value"}}
	var lifetimes []time.Duration
	prepare := func(lifetime time.Duration) error {
		lifetimes = append(lifetimes, lifetime)
		return nil
	}
	zone, err := provider.ReconcileChallenge(t.Context(), challenge, prepare)
	if err != nil || len(zone.Nameservers) != 2 || zone.ChangeID == "" {
		t.Fatalf("present local DNS: %+v %v", zone, err)
	}
	if ready, err := provider.ChangeReady(t.Context(), zone.ChangeID); err != nil || !ready {
		t.Fatalf("change readiness: %t %v", ready, err)
	}
	if _, err := provider.ReconcileChallenge(t.Context(), challenge, prepare); err != nil || len(lifetimes) != 1 {
		t.Fatal("unchanged provider read prepared a new cache bound", lifetimes, err)
	}
	for _, query := range []struct {
		name    string
		rrtype  uint16
		wantTTL uint32
	}{
		{f.domain, dnswire.TypeSOA, 1},
		{challenge.RecordName, dnswire.TypeTXT, 60},
	} {
		request := new(dnswire.Msg)
		request.SetQuestion(dnswire.Fqdn(query.name), query.rrtype)
		writer := new(fixtureDNSResponse)
		f.dns(writer, request)
		if writer.reply == nil || len(writer.reply.Answer) != 1 || writer.reply.Answer[0].Header().Ttl != query.wantTTL {
			t.Fatalf("DNS wire TTL differs from Route 53 listing for %s: %v", query.name, writer.reply)
		}
	}
	challenge.PreviouslyOwnedValues, challenge.DesiredOwnedValues = challenge.DesiredOwnedValues, nil
	if _, err := provider.ReconcileChallenge(t.Context(), challenge, prepare); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.records) != 1 || f.records[f.domain+"/SOA"].Type != "SOA" {
		t.Fatal("local DNS retained cleaned challenge records")
	}
	if len(lifetimes) != 2 || lifetimes[0] != time.Second || lifetimes[1] != time.Minute {
		t.Fatalf("local cache bounds did not reflect SOA and previous TXT TTLs: %v", lifetimes)
	}
}

type fixtureDNSResponse struct {
	dnswire.ResponseWriter
	reply *dnswire.Msg
}

func (w *fixtureDNSResponse) WriteMsg(reply *dnswire.Msg) error {
	w.reply = reply
	return nil
}
