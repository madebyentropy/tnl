//go:build !js || !wasm

package service

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/toolbar"
	"github.com/madebyentropy/tnl/internal/security/credentials"
	"github.com/madebyentropy/tnl/internal/transport/httpstream"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

const (
	maximumFeedbackBrowsers = 128
	maximumFailedRequests   = 20
)

type feedbackRuntime struct {
	client      FeedbackClient
	state       feedbackState
	previewID   string
	serviceID   string
	service     string
	projectRoot string
	projectID   string
	runID       string
	hostname    string
	number      int64
	token       credentials.ServiceRunToken
	mu          sync.Mutex
	browsers    map[[32]byte]*browserTrail
	asset       []byte
	assetPath   string
	demo        bool
	handlerOnce sync.Once
	handler     http.Handler
	stopDemo    context.CancelFunc
	demoDone    chan struct{}
	alias       bool
}

func newFeedbackRuntime(config HTTP) (*feedbackRuntime, error) {
	if !config.Feedback {
		return nil, nil
	}
	if config.State == nil || config.Control == nil || !opaqueid.Valid(config.PreviewID, opaqueid.PreviewPrefix) || config.ProjectService == "" ||
		!config.Demo && (config.ProjectRoot == "" || config.FeedbackProjectID == "") {
		return nil, errors.New("service: feedback requires a configured preview, project service, and local project identity")
	}
	asset, assetPath := toolbar.Script()
	return &feedbackRuntime{
		demo:   config.Demo,
		client: config.Control, state: config.State, previewID: config.PreviewID, serviceID: config.Subject.ID,
		service: config.ProjectService, projectRoot: config.ProjectRoot, projectID: config.FeedbackProjectID,
		runID: config.RunID, hostname: config.Hostname, number: config.Number, token: config.Token,
		browsers: make(map[[32]byte]*browserTrail), asset: asset, assetPath: assetPath,
	}, nil
}

func (f *feedbackRuntime) local(ctx context.Context, access controlv1.FeedbackReviewerAccess) (*clientstate.FeedbackStore, error) {
	if f.state == nil {
		return nil, errors.New("service: feedback client state is unavailable")
	}
	authorize := func(ctx context.Context, service, operation string) (controlv1.FeedbackAuthorization, error) {
		if service != f.serviceID {
			return controlv1.FeedbackAuthorization{}, clientstate.ErrFeedbackNotFound
		}
		return f.authorize(ctx, access, operation)
	}
	if f.demo {
		return f.state.DemoFeedback(ctx, f.previewID, authorize)
	}
	return f.state.Feedback(ctx, f.projectID, f.previewID, authorize)
}

func (f *feedbackRuntime) authorize(ctx context.Context, access controlv1.FeedbackReviewerAccess, operation string) (controlv1.FeedbackAuthorization, error) {
	result, err := f.client.AuthorizeReviewerFeedback(ctx, f.serviceID, f.runID, controlv1.AuthorizeReviewerFeedbackRequest{
		PreviewId: f.previewID, Hostname: f.hostname, RunNumber: f.number, Operation: controlv1.FeedbackOperation(operation), Access: access,
	}, f.token)
	if err != nil {
		return result, err
	}
	now := time.Now()
	if result.ServiceId != f.serviceID || result.PreviewId != f.previewID || string(result.Operation) != operation ||
		result.ServiceRunId != f.runID || result.RunNumber != f.number ||
		result.Actor != "reviewer" || !result.ExpiresAt.After(now) || result.ExpiresAt.After(now.Add(5*time.Second)) ||
		result.Author.IdentityId == nil || *result.Author.IdentityId == "" || !result.Author.Verified || result.Author.DisplayName == "" {
		return controlv1.FeedbackAuthorization{}, clientstate.ErrFeedbackAccess
	}
	return result, nil
}

func (f *feedbackRuntime) close(ctx context.Context) error {
	if f == nil || !f.demo || f.alias {
		return nil
	}
	if f.stopDemo != nil {
		f.stopDemo()
		<-f.demoDone
	}
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	return f.state.DiscardDemoFeedback(cleanup, f.previewID)
}
func (f *feedbackRuntime) responseHooks(hooks httpstream.ResponseHooks) httpstream.ResponseHooks {
	modify, observe := hooks.ModifyHTML, hooks.ObserveStatus
	hooks.ModifyHTML = func(response *http.Response) error {
		if modify != nil {
			if err := modify(response); err != nil {
				return err
			}
		}
		return toolbar.Inject(response)
	}
	hooks.ObserveStatus = func(request *http.Request, status int) {
		if observe != nil {
			observe(request, status)
		}
		f.observe(request, status)
	}
	return hooks
}
