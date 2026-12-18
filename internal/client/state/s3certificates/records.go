// package s3certificates owns conditional certificate object I/O. it has
// no authority over names, issuance or publisher lifetimes.
package s3certificates

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
)

type store struct {
	client *s3.Client
	bucket string
}

func Validate(bucket, region, endpoint string) error {
	if bucket == "" || strings.ContainsAny(bucket, " /:\\") || region == "" {
		return errors.New("certificate bucket and region required")
	}
	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("expected HTTPS certificate store endpoint")
		}
	}
	return nil
}

func New(cfg aws.Config, bucket, endpoint string) (certificatestore.Records, error) {
	if err := Validate(bucket, cfg.Region, endpoint); err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.ClientLogMode = 0
		o.BaseEndpoint = nil
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = true
		}
	})
	return &store{client: client, bucket: bucket}, nil
}

func (s *store) Load(ctx context.Context, key string, limit int64) ([]byte, string, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: aws.String("certificates/" + key)})
	if err != nil {
		var missing *types.NoSuchKey
		if errors.As(err, &missing) {
			return nil, "", nil
		}
		return nil, "", err
	}
	data, err := io.ReadAll(io.LimitReader(out.Body, limit+1))
	if err = errors.Join(err, out.Body.Close()); err != nil {
		clear(data)
		return nil, "", err
	}
	revision := aws.ToString(out.ETag)
	if int64(len(data)) > limit || revision == "" || revision == "*" {
		clear(data)
		return nil, "", certificatestore.ErrPublisherStateConflict
	}
	return data, revision, nil
}

func (s *store) Create(ctx context.Context, key string, data []byte) error {
	return s.put(ctx, key, data, aws.String("*"), nil)
}

func (s *store) Replace(ctx context.Context, key, revision string, data []byte) error {
	if revision == "" || revision == "*" {
		return certificatestore.ErrRecordChanged
	}
	return s.put(ctx, key, data, nil, &revision)
}

func (s *store) put(ctx context.Context, key string, data []byte, create, match *string) error {
	in := &s3.PutObjectInput{
		Bucket: &s.bucket, Key: aws.String("certificates/" + key),
		Body: bytes.NewReader(data), IfNoneMatch: create, IfMatch: match,
	}
	_, err := s.client.PutObject(ctx, in)
	var api smithy.APIError
	if errors.As(err, &api) && (api.ErrorCode() == "PreconditionFailed" || api.ErrorCode() == "ConditionalRequestConflict") {
		return certificatestore.ErrRecordChanged
	}
	return err
}
