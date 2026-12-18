package processidentity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type Control interface {
	PublisherRuntime(context.Context, controlv1.PublisherRuntimeRequest) (controlv1.PublisherRuntimeResponse, error)
}

type Owner struct {
	mu                          sync.Mutex
	control                     Control
	server, id, key, scope, run string
	private                     publisherproof.PrivateKey
	stage                       publisherRuntimeStage
}

// the epoch belongs to the inspected process run. only a confirmed start owns
// a lease; stop is terminal for this Owner even if another process starts later.
type publisherRuntimeStage interface{ publisherRuntimeStage() }
type runtimeInspected struct{ epoch int64 }
type runtimeRunning struct{ epoch int64 }
type runtimeStopped struct{}

func (runtimeInspected) publisherRuntimeStage() {}
func (runtimeRunning) publisherRuntimeStage()   {}
func (runtimeStopped) publisherRuntimeStage()   {}

func (o *Owner) expectedEpochLocked() int64 {
	switch stage := o.stage.(type) {
	case runtimeInspected:
		return stage.epoch
	case runtimeRunning:
		return stage.epoch
	default:
		return 0
	}
}

func (*Owner) String() string   { return "publisher runtime" }
func (*Owner) GoString() string { return "publisher runtime" }

func New(control Control, server, id, key, scope string, private publisherproof.PrivateKey) (*Owner, error) {
	if control == nil || server == "" || id == "" || key == "" || scope == "" || len(private) != publisherproof.PrivateKeySize {
		return nil, publisherproof.ErrProof
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return &Owner{control: control, server: strings.TrimSuffix(server, "/"), id: id, key: key, scope: scope, private: append(publisherproof.PrivateKey(nil), private...), run: hex.EncodeToString(nonce[:])}, nil
}

func (o *Owner) call(ctx context.Context, action controlv1.PublisherRuntimeRequestAction) (controlv1.PublisherRuntimeResponse, error) {
	epoch := o.expectedEpochLocked()
	proof, err := publisherproof.Sign(o.id, o.key, publisherproof.RuntimeScope(o.scope, string(action), o.run, epoch), o.server+"/v1/publisher/runtimes/"+o.id+"/"+string(action), o.private, time.Now())
	if err != nil {
		return controlv1.PublisherRuntimeResponse{}, err
	}
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return o.control.PublisherRuntime(call, controlv1.PublisherRuntimeRequest{PublisherIdentityId: o.id, ScopeId: o.scope, ProcessRunId: o.run, ExpectedEpoch: epoch, Action: action, Assertion: proof})
}

func (o *Owner) Renew(ctx context.Context) (controlv1.PublisherRuntimeResponse, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, stopped := o.stage.(runtimeStopped); stopped {
		return controlv1.PublisherRuntimeResponse{}, failure.Wrap("renew stopped publisher runtime", failure.ServerConflict, errors.New("publisher runtime stopped"))
	}
	if o.stage == nil {
		r, err := o.call(ctx, controlv1.RuntimeInspect)
		if err != nil {
			return r, err
		}
		if r.Epoch < 0 || r.Epoch == math.MaxInt64 {
			return r, failure.Wrap("read publisher runtime epoch", failure.ServerResponseInvalid, publisherproof.ErrProof)
		}
		o.stage = runtimeInspected{epoch: r.Epoch}
	}
	action := controlv1.RuntimeRenew
	_, starting := o.stage.(runtimeInspected)
	if starting {
		action = controlv1.RuntimeStart
	}
	r, err := o.call(ctx, action)
	if err != nil {
		return r, err
	}
	expected := o.expectedEpochLocked()
	if starting {
		expected++
	}
	if r.Epoch != expected || r.LeaseExpiresAt == nil || !r.LeaseExpiresAt.After(time.Now()) {
		return r, failure.Wrap("read publisher runtime lease", failure.ServerResponseInvalid, publisherproof.ErrProof)
	}
	o.stage = runtimeRunning{epoch: r.Epoch}
	return r, nil
}

func (o *Owner) Stop(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, running := o.stage.(runtimeRunning); !running {
		return nil
	}
	_, err := o.call(ctx, controlv1.RuntimeStop)
	if err == nil {
		o.stage = runtimeStopped{}
	}
	return err
}
