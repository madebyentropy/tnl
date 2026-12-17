// the restored MicroVM and the ECS task use the same assignment publisher.
// the process owns AWS identity, admission protection and final shutdown.
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/madebyentropy/tnl/internal/client/authority"
	"github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state/s3certificates"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/observability/operatorlog"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/transport/targettransport"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "health" {
		if !healthy() {
			os.Exit(1)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := serve(ctx)
	cancel()
	if err != nil {
		log.Printf("publisher=stopped cause=%s", operatorlog.CauseClass(err))
		os.Exit(1)
	}
}

func serve(ctx context.Context) error {
	switch os.Getenv("COMPUTE") {
	case "microvm":
		return serveHooks(ctx)
	case "ecs":
		return serveTask(ctx)
	default:
		return errors.New("missing AWS compute type")
	}
}

func runtimeConfig(ctx context.Context) (aws.Config, error) {
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return config.LoadDefaultConfig(setup, config.WithRegion(os.Getenv("REGION")))
}

func publisher(cfg aws.Config, ref, cluster, service, task string) (deployment.IntegrationRuntime, error) {
	var r deployment.IntegrationRuntime
	origin := os.Getenv("CONTROL_URL")
	c, err := control.New(origin, nil, "")
	if err != nil {
		return r, err
	}
	a, err := authority.New(origin, nil, "")
	if err != nil {
		return r, err
	}
	store, err := s3certificates.New(cfg, os.Getenv("CERTIFICATE_BUCKET"), "")
	if err != nil {
		return r, err
	}
	r.Control, r.Authority, r.Reference, r.Certificates = c, a, ref, store
	r.Evidence = func(ctx context.Context, origin string, body controlv1.IntegrationPublisherRequest, now time.Time) (controlv1.IntegrationEvidence, error) {
		credentials, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return controlv1.IntegrationEvidence{}, integrationproof.ErrUnavailable
		}
		return integrationproof.AWSPublisher(ctx, origin, body, credentials, cfg.Region, cluster, service, task, now)
	}
	r.PublicationFailed = func(id string, err error) {
		log.Printf("service_id=%s publication=failed cause=%s", id, publicationCause(err))
	}
	return r, nil
}

func publicationCause(err error) string {
	switch {
	case errors.Is(err, targettransport.ErrTargetPlaintext):
		return "target_requires_tls"
	case errors.Is(err, targettransport.ErrTargetTLS):
		return "target_tls"
	case errors.Is(err, deployment.ErrAssignment):
		return "invalid_assignment"
	}
	if reason, ok := failure.ReasonOf(err); ok {
		return string(reason)
	}
	return operatorlog.CauseClass(err)
}

func recordStatus(s deployment.IntegrationStatus) {
	if s.PendingApproval {
		log.Print("publisher=pending_approval")
	} else if s.DisplayID != "" {
		drain := "none"
		if !s.DrainUntil.IsZero() {
			drain = s.DrainUntil.UTC().Format(time.RFC3339)
		}
		log.Printf("publisher=%s current=%t assignments=%d services=%d ready=%d failed=%d streams=%d drain_until=%s",
			s.DisplayID, s.Current, s.Assignments, s.Services, s.Ready, s.Failed, s.ActiveStreams, drain)
	}
}
