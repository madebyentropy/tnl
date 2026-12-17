package installed

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/publisher/deployment"
)

// the supervisor remembers which installation to reopen. the installation
// key and service keys stay in the host's private storage.
type HostInstallation struct {
	Reference    string                      `json:"reference"`
	Certificates deployment.HostCertificates `json:"certificates"`
}

func validHostJob(j Job) bool {
	if j.Integration == nil || !opaqueid.Valid(j.Integration.Reference, opaqueid.IntegrationSetupPrefix) ||
		!naming.ValidServiceName(j.Name) || !filepath.IsAbs(j.StateDir) || filepath.Clean(j.StateDir) != j.StateDir ||
		j.ServiceID != "" || j.Protocol != "" || j.GrantID != "" || j.PublisherIdentityID != "" || j.Target != "" ||
		j.Trust != nil || j.TrustRevision != 0 || j.PathSelection != "" || len(j.ServerCAPEM) != 0 {
		return false
	}
	s := j.Integration.Certificates
	return s.Validate() == nil && (s.Directory == "" || filepath.IsAbs(s.Directory) && filepath.Clean(s.Directory) == s.Directory)
}

func (r *Registry) InstallHost(ctx context.Context, h deployment.Host, storage deployment.HostCertificates, telemetryDisabled bool) (Job, error) {
	root, err := filepath.Abs(h.StateDir)
	if err != nil || h.StateDir == "" {
		return Job{}, ErrScope
	}
	if storage.Directory != "" {
		storage.Directory, err = filepath.Abs(storage.Directory)
		if err != nil {
			return Job{}, ErrScope
		}
	}
	runtime, err := h.Runtime(ctx, storage)
	if err != nil {
		return Job{}, err
	}
	job := Job{Kind: KindIntegration, Server: runtime.Control.ControlURL(), Name: h.Name, StateDir: root,
		TelemetryDisabled:        telemetryDisabled,
		AllowClassicalControlTLS: httpclient.ClassicalControlTLSAllowed(ctx),
		Integration:              &HostInstallation{Reference: runtime.Reference, Certificates: storage}}
	return r.installHost(ctx, job)
}

func (r *Registry) installHost(ctx context.Context, job Job) (Job, error) {
	if job.Kind != KindIntegration || job.ID != "" || validateJob(&job) != nil {
		return Job{}, ErrScope
	}
	return r.install(ctx, job, func(old *Job, next Job) error {
		if old != nil && (old.StateDir != next.StateDir || old.Name != next.Name) {
			return ErrScope
		}
		return nil
	})
}

func (e Engine) serveHost(ctx context.Context, job Job, attempts uint64) (bool, error) {
	h := deployment.Host{Name: job.Name, StateDir: job.StateDir}
	r, err := h.Runtime(ctx, job.Integration.Certificates)
	if err != nil {
		return false, hostJobError(err)
	}
	if r.Reference != job.Integration.Reference || r.Control.ControlURL() != job.Server {
		return false, ErrUnsafeState
	}
	r.ShutdownContext, r.ShutdownDeadline = e.ShutdownContext, e.ShutdownDeadline
	r.Telemetry = e.Telemetry
	r.TargetDiscovery = e.TargetDiscovery
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	var last JobState
	var statusErr error
	r.Observe = func(s deployment.IntegrationStatus) {
		if work.Err() != nil || s == (deployment.IntegrationStatus{}) {
			return
		}
		state := JobReconciling
		switch {
		case s.PendingApproval:
			state = JobProvisioning
		case s.Current && s.Ready == s.Services:
			state = JobReady
		case s.Failed > 0:
			state = JobRetrying
		}
		if state != last {
			last = state
			if statusErr = e.status(work, job, Status{State: state, Attempts: attempts}); statusErr != nil {
				cancel()
			}
		}
	}
	err = r.Serve(work)
	return last == JobReady, errors.Join(statusErr, hostJobError(err))
}

// the installation can be removed between reading the job and acquiring
// its process lock. block the saved job in either case.
func hostJobError(err error) error {
	if failure.OnlyAny(err, deployment.ErrHostMissing, deployment.ErrHostConflict) {
		return ErrUnsafeState
	}
	return err
}
