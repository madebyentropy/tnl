package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	awsstack "github.com/madebyentropy/tnl/deploy/aws"
)

func (r *release) publish(ctx context.Context, cfg aws.Config, d awsstack.Distribution) error {
	if err := r.image.push(ctx, ecr.NewFromConfig(cfg), d.Repository, r.commit); err != nil {
		return err
	}
	client := s3.NewFromConfig(cfg)
	for name, data := range r.objects {
		ext := ".zip"
		if name == "console" {
			ext = ".yaml"
		}
		if err := put(ctx, client, d, hash(data)+ext, data); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	// bind a retry of this commit to the same regional builds and template.
	record, err := json.Marshal(struct {
		Catalog  awsstack.Catalog `json:"regions"`
		Template string           `json:"template"`
	}{r.catalog, hash(r.objects["console"])})
	if err != nil {
		return err
	}
	return put(ctx, client, d, "releases/"+r.commit+".json", record)
}

func put(ctx context.Context, client *s3.Client, d awsstack.Distribution, key string, data []byte) error {
	sum := sha256.Sum256(data)
	_, err := client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &d.Bucket, Key: &key, Body: bytes.NewReader(data), ExpectedBucketOwner: &d.RepositoryAccount,
		IfNoneMatch: aws.String("*"), ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(sum[:])),
	})
	var api smithy.APIError
	if err != nil && (!errors.As(err, &api) || api.ErrorCode() != "PreconditionFailed") {
		return err
	}
	// a successful upload with the release role says nothing about whether
	// another account can fetch the bytes. read without AWS credentials.
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	opts := client.Options()
	url := "https://" + d.Bucket + ".s3." + opts.Region + ".amazonaws.com/" + key
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("public read of %s returned %s", key, res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(len(data))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(body, data) {
		return fmt.Errorf("published object %s differs from this release", key)
	}
	return nil
}
