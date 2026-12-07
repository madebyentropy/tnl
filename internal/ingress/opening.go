package ingress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

func backendAttemptContext(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	if remaining <= 1 {
		return context.WithCancel(ctx)
	}
	deadline, _ := ctx.Deadline()
	// reserve a share for each alternate even under a short overall deadline.
	return context.WithTimeout(ctx, min(alternateAttemptTimeout, time.Until(deadline)/time.Duration(remaining)))
}

// writeSetup counts visitor bytes separately from PROXY v2 metadata. a failed
// metadata write or a ClientHello failure before any visitor byte can be retried.
// join the cancellation callback before clearing the live stream's deadline.
func writeSetup(ctx, attempt context.Context, connection net.Conn, header, prefix []byte) (written int64, err error) {
	deadline, _ := attempt.Deadline()
	if err = connection.SetDeadline(deadline); err != nil {
		return
	}
	done := make(chan struct{})
	stop := context.AfterFunc(attempt, func() { _ = connection.SetDeadline(time.Now()); close(done) })
	defer func() {
		if !stop() {
			<-done
		}
		// a successful complete visitor write has committed this relay. the
		// alternate deadline cannot turn it into a failed connection merely
		// because the transport returned after that deadline. keep the overall
		// setup deadline, explicit cancellation, and every actual write error.
		complete := err == nil && written > 0 && written == int64(len(prefix))
		if !complete || !errors.Is(attempt.Err(), context.DeadlineExceeded) {
			err = errors.Join(err, attempt.Err())
		}
		if until, ok := ctx.Deadline(); ok && !until.After(time.Now()) {
			err = errors.Join(err, context.DeadlineExceeded)
		}
		err = errors.Join(err, ctx.Err(), connection.SetDeadline(time.Time{}))
	}()
	if err = writeAll(connection, header); err != nil {
		return 0, fmt.Errorf("ingress: write proxy header: %w", err)
	}
	if err = attempt.Err(); err != nil {
		return 0, err
	}
	written, err = writeAllCount(connection, prefix)
	if err != nil {
		err = fmt.Errorf("ingress: write visitor prefix: %w", err)
	}
	return
}

func writeAll(writer io.Writer, data []byte) error {
	_, err := writeAllCount(writer, data)
	return err
}

func writeAllCount(writer io.Writer, data []byte) (int64, error) {
	return io.Copy(writer, bytes.NewReader(data))
}
