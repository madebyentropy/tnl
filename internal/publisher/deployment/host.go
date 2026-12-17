//go:build !js || !wasm

package deployment

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"path/filepath"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/madebyentropy/tnl/internal/client/authority"
	"github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/client/state/certificatestore"
	"github.com/madebyentropy/tnl/internal/client/state/s3certificates"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// Host selects a local installation, independent of a checkout or a user's
// control session. renaming the remote integration does not change this path.
type Host struct {
	StateDir, Name string
	HTTPClient     *http.Client
}

type HostCertificates struct {
	Directory string `json:"directory,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Region    string `json:"region,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
}

type HostPairing struct {
	Server       string                         `json:"server"`
	Team         string                         `json:"team"`
	Name         string                         `json:"name"`
	Registration string                         `json:"registration,omitempty"`
	Fingerprint  string                         `json:"fingerprint"`
	Setup        controlv1.IntegrationReference `json:"setup"`
}

var (
	ErrHostMissing  = errors.New("pair this host first")
	ErrHostConflict = errors.New("host installation does not match the saved pairing")
	ErrHostStorage  = errors.New("select a certificate directory or an S3 bucket and region")
	ErrHostRunning  = errors.New("stop local publishers before changing the pairing")
)

func (h Host) files() (*state.PrivateDirectory, error) {
	if !naming.ValidServiceName(h.Name) || h.StateDir == "" {
		return nil, ErrHostConflict
	}
	root, err := state.PrepareRoot(h.StateDir)
	if err != nil {
		return nil, err
	}
	parent, err := state.OpenPrivateDirectory(filepath.Join(root, "integrations"))
	if err != nil {
		return nil, err
	}
	return state.OpenPrivateDirectory(filepath.Join(parent.Path(), h.Name))
}

func (h Host) saved(files *state.PrivateDirectory) (HostPairing, error) {
	var p HostPairing
	data, found, err := files.Read("installation.json", 8192)
	if err != nil {
		return p, err
	}
	if !found {
		return p, ErrHostMissing
	}
	if json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil ||
		p.Name != h.Name || !opaqueid.Valid(p.Setup.Reference, opaqueid.IntegrationSetupPrefix) ||
		p.Setup.SetupUrl != p.Server+"/setup/host/"+p.Setup.Reference || p.Fingerprint == "" {
		return HostPairing{}, ErrHostConflict
	}
	return p, files.Sync("installation.json")
}

// persist the installation key before reporting. retrying a lost response
// must prove the same host. process keys never use this directory.
func hostKey(files *state.PrivateDirectory, create bool) (publisherproof.PrivateKey, error) {
	const name = "installation.key"
	data, found, err := files.Read(name, publisherproof.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	if found {
		defer clear(data)
		if err = files.Sync(name); err != nil {
			return nil, err
		}
		return publisherproof.NewPrivateKey(data)
	}
	if !create {
		return nil, ErrHostConflict
	}
	_, key, err := publisherproof.GenerateKey()
	if err != nil {
		return nil, err
	}
	if err = files.Write(name, key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// Pair reports one host and returns immediately. neither creating a key nor
// receiving a setup URL gives the host permission to publish.
func (h Host) Pair(ctx context.Context, server, team, registration string) (p HostPairing, result error) {
	if !naming.ValidAuthorityLabel(team) && !opaqueid.Valid(team, opaqueid.TeamPrefix) || registration != "" && !opaqueid.Valid(registration, opaqueid.IntegrationPrefix) {
		return p, ErrHostConflict
	}
	c, err := control.New(server, h.HTTPClient, "")
	if err != nil {
		return p, err
	}
	server = c.ControlURL()
	files, err := h.files()
	if err != nil {
		return p, err
	}
	lock, err := files.Lock(ctx, "pair.lock")
	if err != nil {
		return p, err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	saved, err := h.saved(files)
	first := errors.Is(err, ErrHostMissing)
	if err != nil && !first {
		return p, err
	}
	if !first && (saved.Server != server || saved.Team != team || saved.Registration != registration) {
		return p, ErrHostConflict
	}
	key, err := hostKey(files, first)
	if err != nil {
		return p, err
	}
	defer clear(key)
	fingerprint, err := integrationproof.HostFingerprint(key)
	if err != nil {
		return p, err
	}
	now := time.Now()
	if !first {
		if saved.Fingerprint != fingerprint {
			return p, ErrHostConflict
		}
		if saved.Setup.ApproveBefore.After(now) {
			return saved, nil
		}
		// a registered process already proved approval. its setup URL stays
		// valid. don't request a new reference while a process is still waiting
		// for the old one, even if its approval window has elapsed.
		processes, err := hostProcesses(files)
		if err != nil {
			return p, err
		}
		for _, process := range processes {
			if process.Publisher != "" && process.LeaseExpiresAt.After(now) {
				return saved, nil
			}
		}
		if len(processes) != 0 {
			return p, ErrHostRunning
		}
	}
	req := controlv1.IntegrationInstallation{Team: team, IntegrationId: registration, Spec: controlv1.IntegrationSpec{Name: h.Name, Provider: "host", Compute: "host"}}
	req.Evidence, err = integrationproof.HostInstallation(server, req, key, now)
	if err != nil {
		return p, err
	}
	ref, err := c.ReportIntegrationInstallation(ctx, req)
	if err != nil {
		return p, err
	}
	if !opaqueid.Valid(ref.Reference, opaqueid.IntegrationSetupPrefix) || ref.SetupUrl != server+"/setup/host/"+ref.Reference || !ref.ApproveBefore.After(now) {
		return p, ErrHostConflict
	}
	p = HostPairing{Server: server, Team: team, Name: h.Name, Registration: registration, Fingerprint: fingerprint, Setup: ref}
	data, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	return p, files.Write("installation.json", data)
}

func (s HostCertificates) Validate() error {
	if s.Bucket == "" && (s.Region != "" || s.Endpoint != "") ||
		s.Bucket != "" && (s.Directory != "" || s3certificates.Validate(s.Bucket, s.Region, s.Endpoint) != nil) {
		return ErrHostStorage
	}
	return nil
}

func (s HostCertificates) open(ctx context.Context, files *state.PrivateDirectory) (certificatestore.Records, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.Bucket == "" {
		if s.Directory == "" {
			s.Directory = filepath.Join(files.Path(), "certificates")
		}
		return state.OpenCertificateRecords(s.Directory)
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(s.Region))
	if err != nil {
		return nil, err
	}
	return s3certificates.New(cfg, s.Bucket, s.Endpoint)
}

func (h Host) Runtime(ctx context.Context, storage HostCertificates) (r IntegrationRuntime, err error) {
	files, err := h.files()
	if err != nil {
		return r, err
	}
	p, err := h.saved(files)
	if err != nil {
		return r, err
	}
	if err := p.checkKey(files); err != nil {
		return r, err
	}
	c, err := control.New(p.Server, h.HTTPClient, "")
	if err != nil {
		return r, err
	}
	a, err := authority.New(p.Server, h.HTTPClient, "")
	if err != nil {
		return r, err
	}
	records, err := storage.open(ctx, files)
	if err != nil {
		return r, err
	}
	r.Control, r.Authority, r.Reference, r.Certificates = c, a, p.Setup.Reference, records
	r.host = &h
	r.Evidence = p.evidence(files)
	return r, nil
}

func (p HostPairing) evidence(files *state.PrivateDirectory) Evidence {
	return func(_ context.Context, origin string, req controlv1.IntegrationPublisherRequest, at time.Time) (controlv1.IntegrationEvidence, error) {
		if origin != p.Server || req.Reference != p.Setup.Reference || req.ActivationId != "" {
			return controlv1.IntegrationEvidence{}, ErrHostConflict
		}
		key, err := hostKey(files, false)
		if err != nil {
			return controlv1.IntegrationEvidence{}, err
		}
		defer clear(key)
		if fingerprint, err := integrationproof.HostFingerprint(key); err != nil || fingerprint != p.Fingerprint {
			return controlv1.IntegrationEvidence{}, ErrHostConflict
		}
		return integrationproof.HostPublisher(origin, req, key, at)
	}
}
