//go:build !js || !wasm

package service

import (
	"context"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// LocalState is the native persistence consumed by service publication. the
// caller owns its database; the run owns feedback workers and demo cleanup.
// portable publishers select CertificateStore instead of native client state.
type LocalState interface {
	CertificateStore
	feedbackState
}

type feedbackState interface {
	Feedback(context.Context, string, string, clientstate.FeedbackAuthorize) (*clientstate.FeedbackStore, error)
	DemoFeedback(context.Context, string, clientstate.FeedbackAuthorize) (*clientstate.FeedbackStore, error)
	DiscardDemoFeedback(context.Context, string) error
	RefreshDemoFeedbackRetention(context.Context, string, time.Time) error
	ResetDemoFeedback(context.Context, controlv1.FeedbackScope, string, []controlv1.FeedbackThread) (bool, error)
}

type nativeHTTPControl interface {
	FeedbackClient
	CreateServiceRunPreview(context.Context, string, string, int64, credentials.ServiceRunToken) (controlv1.Preview, error)
}

func validateFeedbackPlatform(bool, bool, string) error { return nil }
