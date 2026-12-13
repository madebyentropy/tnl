package ingress

import (
	"errors"
	"testing"
	"testing/synctest"

	"github.com/madebyentropy/tnl/internal/transport/muxsession"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	quic "github.com/quic-go/quic-go"
)

func TestSharedPeerRejectedCandidateSeparatesResetFromJoinedCleanup(t *testing.T) {
	physical := errors.New("independent candidate close failed")
	remote := &quic.StreamError{StreamID: 4, Remote: true, ErrorCode: 1}
	local := &quic.StreamError{StreamID: 4, ErrorCode: 1}
	idle := &quic.IdleTimeoutError{}
	for _, test := range []struct {
		name    string
		close   error
		cleanup error
	}{
		{"remote reset", remote, nil},
		{"reset and physical failure", errors.Join(remote, physical), physical},
		{"local reset", local, local},
		{"idle timeout", idle, idle},
		{"transport close", &muxsession.QUICTransportCloseError{Err: physical}, physical},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newPeerRepairFixture(t, 0)
				f.activationReject = true
				f.closeErr = test.close
				f.closeEntered, f.closeRelease = make(chan struct{}), make(chan struct{})
				result := make(chan error, 1)
				go func() { result <- f.p.openCarrier(f.ctx, f.state, f.state.Relays[1], nil) }()
				<-f.closeEntered
				synctest.Wait()
				select {
				case err := <-result:
					t.Fatal("candidate returned before physical close joined", err)
				default:
				}
				close(f.closeRelease)
				err := <-result
				if !errors.Is(err, ErrServiceAdmission) || errors.Is(err, errSharedPeerUnsupported) {
					t.Fatal("candidate cleanup lost activation rejection or allowed downgrade", err)
				}
				if f.p.carriers[1] != nil || f.activations.Load() != 1 {
					t.Fatal("rejected candidate carried packets or skipped activation")
				}
				wantCleanup := test.cleanup
				var cleanup *tunnel.SessionCleanupError
				if wantCleanup == nil {
					if recorded := f.p.cleanup.Err(); recorded != nil || errors.As(err, &cleanup) {
						t.Fatal("candidate recorded prior delivery loss as failed physical cleanup", err, recorded)
					}
				} else if recorded := f.p.cleanup.Err(); !errors.Is(err, wantCleanup) || !errors.Is(recorded, wantCleanup) || !errors.As(err, &cleanup) {
					t.Fatal("candidate lost an independent cleanup failure", err, recorded)
				}
				f.assertSurvivor(t)
			})
		})
	}
}
