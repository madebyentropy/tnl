package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
)

func classifyDatabaseTransport(operation failure.Operation, err error) error {
	var transport *controlstate.DatabaseTransportError
	if !errors.As(err, &transport) {
		return err
	}
	reason := failure.ServerDatabaseTLSRejected
	var network net.Error
	var syscall *os.SyscallError
	if transport.Code == "tls_handshake_failed" &&
		(errors.As(transport.Err, &network) && network.Timeout() ||
			errors.As(transport.Err, &syscall) ||
			errors.Is(transport.Err, io.EOF) || errors.Is(transport.Err, io.ErrUnexpectedEOF) ||
			errors.Is(transport.Err, context.Canceled)) {
		reason = failure.DatabaseUnavailable
	}
	setting := failure.SettingDatabaseURL
	if operation == "migrate" {
		setting = failure.SettingDatabaseDirectURL
	}
	return failure.WrapSetting(operation, reason, setting, err)
}
