// the customer launcher can only read its own service and signal demand.
// application auto scaling owns every change to desired count.
package main

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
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
}

type launcher struct {
	client services
	name   string
	out    io.Writer
}

var errRejected = errors.New("publisher wake rejected")

func (l launcher) handle(ctx context.Context, raw jsontext.Value) (publisherwake.Result, error) {
	var r publisherwake.Request
	var empty publisherwake.Result
	if len(raw) > 1024 || json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)) != nil || !r.Valid(time.Now()) || l.name == "" {
		return empty, errRejected
	}
	ctx, cancel := context.WithDeadline(ctx, time.Unix(r.ExpiresAt, 0))
	defer cancel()
	response, err := l.client.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &l.name, Services: []string{l.name}})
	if err != nil || response == nil || len(response.Services) != 1 || len(response.Failures) != 0 || ctx.Err() != nil {
		return empty, errRejected
	}
	s := response.Services[0]
	if aws.ToString(s.Status) != "ACTIVE" || aws.ToString(s.ServiceName) != l.name || !r.Valid(time.Now()) {
		return empty, errRejected
	}
	if s.DesiredCount == 0 {
		// a stale read can only request a positive step within the fixed
		// bounds. writing desiredCount=1 here could undo a concurrent scale-out.
		line, err := json.Marshal(map[string]any{
			"_aws": map[string]any{
				"Timestamp": time.Now().UnixMilli(),
				"CloudWatchMetrics": []map[string]any{{
					"Namespace":  "tnl/Publisher",
					"Dimensions": [][]string{{"Service"}},
					"Metrics":    []map[string]any{{"Name": "Wake", "Unit": "Count", "StorageResolution": 1}},
				}},
			},
			"Service": l.name, "Wake": 1,
		})
		if err != nil {
			return empty, err
		}
		if _, err = l.out.Write(append(line, '\n')); err != nil {
			return empty, err
		}
	}
	return publisherwake.Result{ID: r.ID}, nil
}

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background())
	if err != nil {
		panic("could not configure ECS")
	}
	l := launcher{client: ecs.NewFromConfig(cfg), name: os.Getenv("SERVICE"), out: os.Stdout}
	lambda.Start(l.handle)
}
