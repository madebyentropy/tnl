package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
)

type service struct {
	desired int32
	calls   int
}

func (s *service) DescribeServices(_ context.Context, in *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	s.calls++
	if aws.ToString(in.Cluster) != "orders" || len(in.Services) != 1 || in.Services[0] != "orders" {
		return nil, errRejected
	}
	return &ecs.DescribeServicesOutput{Services: []types.Service{{Status: aws.String("ACTIVE"), ServiceName: aws.String("orders"), DesiredCount: s.desired}}}, nil
}

func TestWakeOnlyAtZero(t *testing.T) {
	const id = "act_0123456789abcdefghijkl"
	const body = `{"activation_id":"` + id + `","assignment_id":"ia_0123456789abcdefghijkl","reference":"setup_0123456789abcdefghijkl","expires_at":%d%s}`
	s := &service{desired: 3}
	var out bytes.Buffer
	l := launcher{client: s, name: "orders", out: &out}
	exp := time.Now().Add(15 * time.Second).Unix()
	for _, bad := range []string{fmt.Sprintf(body, exp, `,"service":"other"`), fmt.Sprintf(body, exp-30, ""), fmt.Sprintf(body, exp+60, "")} {
		if _, err := l.handle(t.Context(), []byte(bad)); err == nil || s.calls != 0 {
			t.Fatal("invalid wake reached ECS")
		}
	}
	for _, n := range []int32{3, 1, 0} {
		s.desired = n
		result, err := l.handle(t.Context(), []byte(fmt.Sprintf(body, exp, "")))
		if err != nil || result.ID != id || n > 0 && out.Len() != 0 {
			t.Fatal("unexpected wake", n, err)
		}
	}
	var metric struct {
		Service string
		Wake    int
	}
	if json.Unmarshal(out.Bytes(), &metric) != nil || metric.Service != "orders" || metric.Wake != 1 {
		t.Fatal("missing wake signal", out.String())
	}
}
