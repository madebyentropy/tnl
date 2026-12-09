package dns

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

func TestIntegrationReusedCAChallengeKeepsSharedTXTUntilLastCleanup(t *testing.T) {
	database, sql, _ := challengeDatabase(t)
	names := []string{"reused-first", "reused-second", "independent"}
	for _, name := range names {
		seedHostedChallenge(t, database, sql, name, "tunnels.example.test", "")
	}
	shared := sha256.Sum256([]byte("shared-token.thumbprint"))
	if _, err := sql.Exec(t.Context(), `UPDATE control.acme_authorizations
		SET authorization_url='https://acme.example.test/authz/shared',
		challenge_url='https://acme.example.test/challenge/shared',challenge_token='shared-token',challenge_digest=$1
		WHERE id IN ('authorization_reused-first','authorization_reused-second')`, shared[:]); err != nil {
		t.Fatal("two local orders could not persist the same pending CA challenge", err)
	}
	independent := sha256.Sum256([]byte("independent"))
	const recordName = "_acme-challenge.member.tunnels.example.test"
	client, provider := route53TestProvider(t, "tunnels.example.test")
	foreign := simpleRecordSet(recordName, types.RRTypeTxt, []string{strconv.Quote("foreign-value")})
	foreign.TTL = aws.Int64(1800)
	client.recordSets[dnsName(recordName)] = []types.ResourceRecordSet{*foreign}
	writes := 0
	client.changeRecords = func(_ context.Context, input *route53.ChangeResourceRecordSetsInput) (*route53.ChangeResourceRecordSetsOutput, error) {
		writes++
		for _, change := range input.ChangeBatch.Changes {
			if change.Action == types.ChangeActionDelete {
				delete(client.recordSets, dnsName(recordName))
			} else {
				client.recordSets[dnsName(recordName)] = []types.ResourceRecordSet{*change.ResourceRecordSet}
			}
		}
		return &route53.ChangeResourceRecordSetsOutput{ChangeInfo: &types.ChangeInfo{
			Id: aws.String(fmt.Sprintf("/change/%d", writes)), Status: types.ChangeStatusInsync,
		}}, nil
	}
	manager, err := NewChallengeManager(database, provider, &challengeVerifierStub{verified: true},
		Config{ManagedDomain: "tunnels.example.test", ManagedZoneID: "Z123"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	manager.now = func() time.Time { return now }
	assertValues := func(owned ...string) {
		t.Helper()
		want := []string{strconv.Quote("foreign-value")}
		for _, value := range owned {
			want = append(want, strconv.Quote(value))
		}
		slices.Sort(want)
		sets := client.recordSets[dnsName(recordName)]
		if len(sets) != 1 {
			t.Fatal("shared TXT RRset was removed", len(sets))
		}
		var values []string
		for _, rr := range sets[0].ResourceRecords {
			values = append(values, aws.ToString(rr.Value))
		}
		slices.Sort(values)
		if !slices.Equal(values, want) {
			t.Fatalf("shared or foreign TXT value changed: got %q, want %q", values, want)
		}
	}
	for _, name := range names {
		if err := manager.PresentSubject(t.Context(), serviceDNSSubject(challengeServiceID(name)), "authorization_"+name); err != nil {
			t.Fatal(err)
		}
	}
	assertValues(challengeTXTValue(shared), challengeTXTValue(independent))
	if writes != 1 {
		t.Fatal("reused challenge was not deduplicated into one complete TXT write", writes)
	}
	if _, err := sql.Exec(t.Context(), `UPDATE control.acme_authorizations SET state='presented'`); err != nil {
		t.Fatal(err)
	}
	if ready, err := manager.VerifySubject(t.Context(), serviceDNSSubject(challengeServiceID(names[0])), "authorization_"+names[0]); err != nil || ready {
		t.Fatal("reused challenge bypassed the previous foreign TXT cache lifetime", ready, err)
	}
	now = now.Add(30 * time.Minute)
	for _, name := range names {
		if ready, err := manager.VerifySubject(t.Context(), serviceDNSSubject(challengeServiceID(name)), "authorization_"+name); err != nil || !ready {
			t.Fatal("shared challenge did not become ready at its persisted deadline", name, ready, err)
		}
	}
	for index, name := range names {
		if _, err := sql.Exec(t.Context(), `UPDATE control.acme_authorizations SET state='cleaning' WHERE id=$1`, "authorization_"+name); err != nil {
			t.Fatal(err)
		}
		before := writes
		if err := manager.CleanupSubject(t.Context(), serviceDNSSubject(challengeServiceID(name)), "authorization_"+name); err != nil {
			t.Fatal(err)
		}
		switch index {
		case 0:
			assertValues(challengeTXTValue(shared), challengeTXTValue(independent))
			if writes != before {
				t.Fatal("first local cleanup rewrote the still-owned shared challenge")
			}
		case 1:
			assertValues(challengeTXTValue(independent))
		case 2:
			assertValues()
		}
		if _, err := sql.Exec(t.Context(), `UPDATE control.acme_authorizations
			SET state='complete',cleanup_completed_at=$2 WHERE id=$1`, "authorization_"+name, now); err != nil {
			t.Fatal(err)
		}
	}
	var retained int
	if err := sql.QueryRow(t.Context(), `SELECT count(*) FROM control.acme_authorizations
		WHERE state='complete' AND cleanup_completed_at IS NOT NULL AND validated_at IS NULL`).Scan(&retained); err != nil || retained != 3 {
		t.Fatal("cleanup lost retained local authorization history", retained, err)
	}
}
