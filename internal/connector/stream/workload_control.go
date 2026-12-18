package stream

import (
	"context"
	"time"

	"github.com/madebyentropy/tnl/internal/connector/workload"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/visitorsubject"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

type workloadControl struct {
	client                       *workload.Client
	subject                      tunnelv1.VisitorSubject
	environment, name, publisher string
}

// NewWorkloadControl borrows the exchanged workload's in-memory key. the caller
// owns workload renewal/revocation; every connection prepares an independent pair.
func NewWorkloadControl(client *workload.Client) (Control, error) {
	return NewWorkloadPublisherControl(client, "", "", "")
}

// pinned selections always use the named binding. the workload's service-ID
// endpoint has no publisher selector and can trigger on-demand compute.
func NewWorkloadPublisherControl(client *workload.Client, environment, name, publisher string) (Control, error) {
	if client == nil || publisher != "" && (!naming.ValidPublisherDisplayID(publisher) || environment == "" || !naming.ValidServiceName(name)) {
		return nil, ErrServiceConnection
	}
	subject, err := client.Subject()
	if err != nil {
		return nil, err
	}
	c := &workloadControl{client: client, subject: subject, environment: environment, name: name, publisher: publisher}
	return NewControlWithConfig(ControlConfig{Signer: c.signer, Resolve: c.resolve, Pair: client.PrepareConnectorPeerPair, RenewPair: client.RenewConnectorPeerPair, RebindPair: client.RebindConnectorPeerPair, RetirePair: client.RetireConnectorPeerPair, Permission: client.VisitorPermission, Close: func(context.Context) error { return nil }})
}
func (c *workloadControl) signer(_ context.Context, identity string) (Signer, error) {
	s, err := c.client.Subject()
	if err != nil {
		return Signer{}, err
	}
	if identity != "" || s != c.subject {
		return Signer{}, ErrServiceConnection
	}
	return Signer{Subject: s, PublicKey: c.client.PublicKey(), Sign: func(message []byte) ([]byte, error) { return c.client.Sign(message), nil }}, nil
}
func (c *workloadControl) resolve(ctx context.Context, service string) (Run, error) {
	var r controlv1.ServiceSelection
	var err error
	if c.publisher != "" {
		r, err = c.client.SelectDeploymentServiceRun(ctx, c.environment, c.name, c.publisher)
	} else {
		r, err = c.client.SelectServiceRun(ctx, service)
	}
	if err != nil {
		return Run{}, err
	}
	if r.ServiceId != service || !visitorsubject.Equal(r.Subject, c.subject) || !opaqueid.Valid(r.ServiceRunId, opaqueid.ServiceRunPrefix) || r.RunNumber < 1 || r.TrustRevision < 1 || !validProtocol(string(r.Protocol)) || !r.ExpiresAt.After(time.Now()) || r.Endpoint == nil {
		return Run{}, ErrServiceConnection
	}
	return Run{ServiceID: service, ServiceRunID: r.ServiceRunId, RunNumber: uint64(r.RunNumber), ValidUntil: r.ExpiresAt, Protocol: string(r.Protocol), TrustRevision: r.TrustRevision, Endpoint: r.Endpoint, PairReady: r.PairReady, Pinned: c.publisher != ""}, nil
}
