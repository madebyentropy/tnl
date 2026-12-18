package main

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

type service struct {
	desired   int32
	calls     int
	writes    int
	afterRead func()
	lostReply bool
}

func (s *service) DescribeServices(_ context.Context, in *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	s.calls++
	if aws.ToString(in.Cluster) != "orders" || len(in.Services) != 1 || in.Services[0] != "orders" {
		return nil, errRejected
	}
	current := types.Service{Status: aws.String("ACTIVE"), ServiceName: aws.String("orders"), DesiredCount: s.desired}
	if s.afterRead != nil {
		s.afterRead()
	}
	return &ecs.DescribeServicesOutput{Services: []types.Service{current}}, nil
}

func (s *service) UpdateService(_ context.Context, in *ecs.UpdateServiceInput, options ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error) {
	s.writes++
	var opts ecs.Options
	for _, option := range options {
		option(&opts)
	}
	want := &ecs.UpdateServiceInput{Cluster: aws.String("orders"), Service: aws.String("orders"), DesiredCount: aws.Int32(1)}
	if opts.RetryMaxAttempts != 1 || !reflect.DeepEqual(in, want) {
		return nil, errRejected
	}
	s.desired = *in.DesiredCount
	if s.lostReply {
		return nil, context.DeadlineExceeded
	}
	return &ecs.UpdateServiceOutput{Service: &types.Service{Status: aws.String("ACTIVE"), ServiceName: in.Service, DesiredCount: s.desired}}, nil
}

func TestWakeOnlyAtZero(t *testing.T) {
	const id = "act_0123456789abcdefghijkl"
	const body = `{"activation_id":"` + id + `","assignment_id":"ia_0123456789abcdefghijkl","reference":"setup_0123456789abcdefghijkl","expires_at":%d%s}`
	s := &service{desired: 3}
	l := launcher{client: s, name: "orders"}
	exp := time.Now().Add(15 * time.Second).Unix()
	raw := []byte(fmt.Sprintf(body, exp, ""))
	if _, err := l.handle(t.Context(), raw); err == nil || s.calls != 0 {
		t.Fatal("disabled launcher reached ECS")
	}
	l.enabled = true
	for _, bad := range []string{fmt.Sprintf(body, exp, `,"service":"other"`), fmt.Sprintf(body, exp-30, ""), fmt.Sprintf(body, exp+60, "")} {
		if _, err := l.handle(t.Context(), []byte(bad)); err == nil || s.calls != 0 {
			t.Fatal("invalid wake reached ECS")
		}
	}
	for _, n := range []int32{3, 1, 0} {
		s.desired = n
		result, err := l.handle(t.Context(), raw)
		if err != nil || result.ID != id || n > 0 && s.writes != 0 || s.desired != max(n, 1) {
			t.Fatal("unexpected wake", n, err)
		}
	}
	if _, err := l.handle(t.Context(), raw); err != nil || s.writes != 1 {
		t.Fatal("duplicate activation changed capacity", err)
	}
	s.desired = 0
	s.afterRead = func() { s.desired = 4 }
	if _, err := l.handle(t.Context(), raw); err != nil || s.writes != 1 || s.desired != 4 {
		t.Fatal("stale read undid scale-out", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.desired, s.afterRead = 0, cancel
	if _, err := l.handle(ctx, raw); err == nil || s.writes != 1 {
		t.Fatal("canceled read authorized an update")
	}
	s.afterRead, s.lostReply = nil, true
	if _, err := l.handle(t.Context(), raw); err == nil || s.writes != 2 || s.desired != 1 {
		t.Fatal("unconfirmed update retried or reported success")
	}
	s.desired = 3
	if _, err := l.handle(t.Context(), raw); err != nil || s.writes != 2 || s.desired != 3 {
		t.Fatal("retry after lost response undid scale-out", err)
	}
}
