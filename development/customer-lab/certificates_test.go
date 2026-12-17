package customerlab_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	"github.com/madebyentropy/tnl/internal/client/state/s3certificates"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

var labAccount = flag.String("tnl-lab-account", "", "expected AWS customer lab account")

func certificateBucket(t *testing.T, ctx context.Context, cfg aws.Config) string {
	t.Helper()
	caller, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil || *labAccount == "" || aws.ToString(caller.Account) != *labAccount {
		t.Fatal("select the expected lab account", err)
	}
	client := s3.NewFromConfig(cfg)
	bucket := "tnl-renewal-" + strings.ToLower(rand.Text())
	create := &s3.CreateBucketInput{Bucket: &bucket}
	if cfg.Region != "us-east-1" {
		create.CreateBucketConfiguration = &types.CreateBucketConfiguration{LocationConstraint: types.BucketLocationConstraint(cfg.Region)}
	}
	if _, err := client.CreateBucket(ctx, create); err != nil {
		t.Fatal(err)
	}
	t.Log("created", bucket)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		list, err := client.ListObjectsV2(cleanup, &s3.ListObjectsV2Input{Bucket: &bucket, ExpectedBucketOwner: labAccount, Prefix: aws.String("certificates/")})
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range list.Contents {
			if _, err := client.DeleteObject(cleanup, &s3.DeleteObjectInput{Bucket: &bucket, ExpectedBucketOwner: labAccount, Key: object.Key}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := client.DeleteBucket(cleanup, &s3.DeleteBucketInput{Bucket: &bucket, ExpectedBucketOwner: labAccount}); err != nil {
			t.Fatal(err)
		}
		t.Log("removed", bucket)
	})
	return bucket
}

// both publishers must have read the old record before either conditional
// write reaches S3. the real store still owns every request and precondition.
type renewalRace struct {
	certificatestore.Records
	writers atomic.Int32
	ready   chan struct{}
}

func (r *renewalRace) Replace(ctx context.Context, key, revision string, data []byte) error {
	if r.writers.Add(1) == 2 {
		close(r.ready)
	}
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-r.ready:
		return r.Records.Replace(ctx, key, revision, data)
	}
}

func TestIntegrationS3CertificateRenewal(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierCustomerLab)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil || cfg.Region == "" {
		t.Fatal("select the customer lab region", err)
	}
	bucket := certificateBucket(t, ctx, cfg)
	records, err := s3certificates.New(cfg, bucket, "")
	if err != nil {
		t.Fatal(err)
	}
	const assignment = "ia_0123456789abcdefghijkl"
	plan := controlv1.CertificatePlan{Scope: "production.shop.example", CacheKey: "production.shop.example",
		Identifiers: []string{"*.production.shop.example"}, ChallengeMethod: controlv1.Dns01}
	open := func(store certificatestore.Records, id string) *certificatestore.CertificateCache {
		t.Helper()
		cache, err := certificatestore.NewShared(store, "https://control.example", "tm_0123456789abcdefghijkl", id, plan)
		if err != nil {
			t.Fatal(err)
		}
		return cache
	}
	issue := func(pending certificatestore.Pending, serial int64) []byte {
		t.Helper()
		now := time.Now()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: plan.Identifiers,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &pending.Key.PublicKey, pending.Key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	hosts := []string{"orders.production.shop.example", "web.production.shop.example"}
	initial := open(records, assignment)
	first, err := initial.Pending(ctx, hosts[0])
	if err != nil {
		t.Fatal(err)
	}
	old, err := initial.Stage(ctx, hosts[0], first, issue(first, 1), time.Now().Add(-time.Minute), "initial")
	if err != nil {
		t.Fatal(err)
	}
	if err := initial.Promote(ctx, hosts[0], old.IssuanceID); err != nil {
		t.Fatal(err)
	}
	race := &renewalRace{Records: records, ready: make(chan struct{})}
	var pending [2]certificatestore.Pending
	var results [2]error
	var group sync.WaitGroup
	for i, host := range hosts {
		cache := open(race, assignment)
		group.Go(func() { pending[i], results[i] = cache.Pending(ctx, host) })
	}
	group.Wait()
	winner := 0
	if results[0] != nil {
		winner = 1
	}
	if results[winner] != nil || !errors.Is(results[1-winner], certificatestore.ErrRecordChanged) {
		t.Fatal("expected exactly one conditional renewal", results[0], results[1])
	}
	restarted := open(records, assignment)
	renewal, err := restarted.Pending(ctx, hosts[1-winner])
	if err != nil || !bytes.Equal(renewal.CSRDER, pending[winner].CSRDER) || renewal.Key.PublicKey.Equal(&first.Key.PublicKey) {
		t.Fatal("replacement publisher did not recover the winning rotated key and CSR", err)
	}
	next, err := restarted.Stage(ctx, hosts[1-winner], renewal, issue(renewal, 2), time.Now().Add(time.Hour), "renewal")
	if err != nil {
		t.Fatal(err)
	}
	current, ok, err := initial.Current(ctx, hosts[0])
	if err != nil || !ok || !current.Certificate.Leaf.Equal(old.Certificate.Leaf) {
		t.Fatal("staging displaced the serving certificate", err)
	}
	if err := open(records, assignment).Promote(ctx, hosts[0], next.IssuanceID); err != nil {
		t.Fatal(err)
	}
	if err := initial.Promote(ctx, hosts[0], old.IssuanceID); !errors.Is(err, certificatestore.ErrRecordChanged) {
		t.Fatal("stale promotion replaced a renewal", err)
	}
	for _, host := range hosts {
		current, ok, err := open(records, assignment).Current(ctx, host)
		if err != nil || !ok || !current.Certificate.Leaf.Equal(next.Certificate.Leaf) {
			t.Fatal("publisher lost the renewed certificate", host, err)
		}
	}
	if _, ok, err := open(records, "ia_0123456789abcdefghijkm").Current(ctx, hosts[0]); ok || err != nil {
		t.Fatal("another assignment inherited the renewed certificate", err)
	}
	t.Log("one conditional renewal won; both siblings recovered the new certificate after restart")
}
