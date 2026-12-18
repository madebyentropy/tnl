package session

import (
	"context"
	"errors"
	"time"

	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/transport/targettransport"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// VerifyVisitorTLS checks one admitted stream without opening a listener or
// sending application data. the publisher terminates this TLS connection.
func VerifyVisitorTLS(ctx context.Context, service controlv1.ServiceSummary, config connectorstream.Config) (result error) {
	config.MaxConnections = 1
	connection, err := prepareConnection(ctx, ctx, service, config)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, connection.Close()) }()
	stream, err := connection.Open(ctx)
	if err != nil {
		return err
	}
	if err := stream.verifyTLS(ctx); err != nil {
		return failure.Wrap("verify visitor TLS", failure.ConnectionTLSRejected, err)
	}
	return context.Cause(ctx)
}

func (s *Conn) verifyTLS(ctx context.Context) error {
	var request []byte
	switch s.owner.metadata.Protocol {
	case "tcp":
		// the connector completes visitor TLS before admitting an opaque stream.
		return nil
	case "mysql":
		// MySQL sends its capabilities before the client can request TLS.
		if err := s.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return err
		}
		greeting, err := targettransport.ReadMySQLPacket(s, targettransport.MySQLMaxPacket)
		if err != nil {
			return err
		}
		request, err = targettransport.MySQLSSLRequest(greeting)
		if err != nil {
			return err
		}
	}
	return s.StartTLS(ctx, request)
}
