// the customer's launcher starts the first task of its own service.
// service auto scaling owns subsequent changes to desired count.
package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/madebyentropy/tnl/internal/transport/publisherwake"
)

type services interface {
	DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	UpdateService(context.Context, *ecs.UpdateServiceInput, ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error)
}

type launcher struct {
	client  services
	name    string
	enabled bool
}

var errRejected = errors.New("publisher wake rejected")

func (l launcher) handle(ctx context.Context, raw jsontext.Value) (publisherwake.Result, error) {
	var r publisherwake.Request
	var empty publisherwake.Result
	if !l.enabled || len(raw) > 1024 || json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)) != nil || !r.Valid(time.Now()) || l.name == "" {
		return empty, errRejected
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(r.ExpiresAt, 0))
	defer cancel()
	confirmed := publisherwake.Result{ID: r.ID}
	// ECS reads are eventually consistent. confirm zero immediately before
	// writing, even on a duplicate invocation. a starting task already counts.
	for range 2 {
		response, err := l.client.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &l.name, Services: []string{l.name}})
		if err != nil || response == nil || len(response.Services) != 1 || len(response.Failures) != 0 || ctx.Err() != nil || !r.Valid(time.Now()) {
			return empty, errRejected
		}
		s := response.Services[0]
		if aws.ToString(s.Status) != "ACTIVE" || aws.ToString(s.ServiceName) != l.name || s.DesiredCount < 0 {
			return empty, errRejected
		}
		if s.DesiredCount > 0 {
			return confirmed, nil
		}
	}
	// UpdateService has no compare-and-set. never replay a write after a
	// lost response: a later invocation must observe the service again.
	updated, err := l.client.UpdateService(ctx, &ecs.UpdateServiceInput{
		Cluster: &l.name, Service: &l.name, DesiredCount: aws.Int32(1),
	}, func(o *ecs.Options) { o.RetryMaxAttempts = 1 })
	if err != nil || updated == nil || updated.Service == nil || ctx.Err() != nil ||
		aws.ToString(updated.Service.ServiceName) != l.name || aws.ToString(updated.Service.Status) != "ACTIVE" || updated.Service.DesiredCount < 1 {
		return empty, errRejected
	}
	return confirmed, nil
}

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		panic("could not configure ECS")
	}
	l := launcher{client: ecs.NewFromConfig(cfg), name: os.Getenv("SERVICE"), enabled: os.Getenv("ON_DEMAND") == "true"}
	lambda.Start(l.handle)
}
