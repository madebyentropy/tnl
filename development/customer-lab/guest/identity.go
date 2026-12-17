package main

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// exercise both ends of the proof against AWS from inside the customer
// account. the lab reference is a fixture and never reaches hosted control.
func identity(parent context.Context, vm, activation string) error {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()
	origin := os.Getenv("CONTROL_URL")
	expected := integrationproof.AWSRuntime{Account: os.Getenv("ACCOUNT"), Region: os.Getenv("REGION"),
		RoleARN: os.Getenv("ROLE_ARN"), RoleID: os.Getenv("ROLE_ID"), MicroVMID: vm}
	cluster, service, task := os.Getenv("CLUSTER"), os.Getenv("SERVICE"), ""
	if vm == "" {
		uri := os.Getenv("ECS_CONTAINER_METADATA_URI_V4")
		if !strings.HasPrefix(uri, "http://169.254.170.2/v4/") {
			return errors.New("missing ECS metadata")
		}
		req, err := http.NewRequestWithContext(ctx, "GET", uri+"/task", nil)
		if err != nil {
			return errors.New("invalid ECS metadata address")
		}
		client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Do(req)
		if err != nil {
			return errors.New("ECS metadata unavailable")
		}
		defer res.Body.Close()
		var metadata struct {
			TaskARN string `json:"TaskARN"`
		}
		prefix := "arn:aws:ecs:" + expected.Region + ":" + expected.Account + ":"
		if res.StatusCode != 200 || json.UnmarshalRead(io.LimitReader(res.Body, 64<<10), &metadata) != nil {
			return errors.New("invalid ECS metadata")
		}
		var ok bool
		task, ok = strings.CutPrefix(metadata.TaskARN, prefix+"task/"+cluster+"/")
		if !ok {
			return errors.New("wrong task cluster")
		}
		expected.Resource = prefix + "service/" + cluster + "/" + service
	}
	public, key, err := publisherproof.GenerateKey()
	if err != nil {
		return err
	}
	defer clear(key)
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(expected.Region))
	if err != nil {
		return errors.New("AWS configuration unavailable")
	}
	credentials, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return errors.New("runtime role unavailable")
	}
	now := time.Now()
	body, err := integrationproof.Registration(origin, "setup_0123456789abcdefghijkl", activation, nil, key, now)
	if err != nil {
		return err
	}
	body.Evidence, err = integrationproof.AWSPublisher(ctx, origin, body, credentials, expected.Region, cluster, service, task, now)
	if err != nil {
		return errors.New("could not sign AWS proof")
	}
	if _, _, err := integrationproof.VerifyProcess(origin, body, time.Now()); err != nil {
		return err
	}
	// ECS can publish RUNNING after the container starts.
	for {
		id, _, err := (integrationproof.AWSVerifier{}).VerifyPublisher(ctx, origin, body, expected, time.Now())
		if err == nil {
			log.Printf("run runtime=%s identity=%x proof=verified", id, sha256.Sum256(public))
			return nil
		}
		if vm != "" {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
	}
}
