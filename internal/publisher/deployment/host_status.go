//go:build !js || !wasm

package deployment

import (
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
)

type AmbiguousHosts struct {
	Names []string
}

func (e *AmbiguousHosts) Error() string { return "multiple local installations are paired" }

// select only saved pairings. a directory can also contain a pending key
// from an interrupted pair, or certificates retained after unpairing.
func SelectHost(root, name string) (Host, error) {
	path := filepath.Join(root, "integrations")
	if name != "" {
		if !naming.ValidServiceName(name) {
			return Host{}, ErrHostConflict
		}
		path = filepath.Join(path, name, "installation.json")
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return Host{}, ErrHostMissing
	} else if err != nil {
		return Host{}, err
	}
	if name != "" {
		return Host{StateDir: root, Name: name}, nil
	}
	dir, err := state.PrepareRoot(root)
	if err != nil {
		return Host{}, err
	}
	parent, err := state.OpenPrivateDirectory(filepath.Join(dir, "integrations"))
	if err != nil {
		return Host{}, err
	}
	entries, err := parent.Entries()
	if err != nil {
		return Host{}, err
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() || !naming.ValidServiceName(entry.Name()) {
			continue
		}
		files, err := state.OpenPrivateDirectory(filepath.Join(parent.Path(), entry.Name()))
		if err != nil {
			return Host{}, err
		}
		// the operation reopens and validates the selected pairing under its
		// own lock. do not read private keys or sync unrelated installations.
		if _, found, err := files.Read("installation.json", 8192); err != nil {
			return Host{}, err
		} else if !found {
			continue
		}
		names = append(names, entry.Name())
	}
	switch len(names) {
	case 0:
		return Host{}, ErrHostMissing
	case 1:
		return Host{StateDir: dir, Name: names[0]}, nil
	default:
		return Host{}, &AmbiguousHosts{Names: names}
	}
}

func (p HostPairing) checkKey(files *state.PrivateDirectory) error {
	key, err := hostKey(files, false)
	if err != nil {
		return err
	}
	defer clear(key)
	fingerprint, err := integrationproof.HostFingerprint(key)
	if err != nil || fingerprint != p.Fingerprint {
		return ErrHostConflict
	}
	return nil
}

type HostStatus struct {
	Name        string        `json:"name"`
	Team        string        `json:"team"`
	Server      string        `json:"server"`
	Fingerprint string        `json:"fingerprint"`
	Processes   []HostProcess `json:"processes"`
}

type HostProcess struct {
	Publisher      string    `json:"publisher,omitempty"`
	State          string    `json:"state"`
	Services       int       `json:"services"`
	Ready          int       `json:"ready"`
	LeaseExpiresAt time.Time `json:"lease_expires_at,omitzero"`
}

func hostProcess(s IntegrationStatus) HostProcess {
	p := HostProcess{Publisher: s.DisplayID, State: "starting", Services: s.Services, Ready: s.Ready, LeaseExpiresAt: s.LeaseExpiresAt}
	switch {
	case s.PendingApproval:
		p.State = "pending approval"
	case !s.DrainUntil.IsZero():
		p.State = "draining"
	case s.Failed > 0:
		p.State = "retrying"
	case s.Current && s.Services == 0:
		p.State = "waiting for services"
	case s.Current && s.Ready == s.Services:
		p.State = "ready"
	}
	return p
}

// pair.lock serializes installation changes, process registration and the
// scan. each process holds its own lock until all its workers have joined.
// a crash releases that lock even if the last saved observation said ready.
func hostProcesses(files *state.PrivateDirectory) ([]HostProcess, error) {
	entries, err := files.Entries()
	if err != nil {
		return nil, err
	}
	processes := []HostProcess{}
	for _, entry := range entries {
		base, ok := strings.CutSuffix(entry.Name(), ".lock")
		if !ok || !strings.HasPrefix(base, "process-") {
			continue
		}
		lock, err := files.TryLock(entry.Name())
		if err == nil {
			if err := errors.Join(lock.Close(), files.Remove(base+".json"), files.Remove(entry.Name())); err != nil {
				return nil, err
			}
			continue
		}
		if !errors.Is(err, state.ErrLocked) {
			return nil, err
		}
		data, found, err := files.Read(base+".json", 4096)
		if err != nil {
			return nil, err
		}
		p := HostProcess{State: "starting"}
		if found && json.Unmarshal(data, &p) != nil {
			return nil, ErrHostConflict
		}
		// only a registered process can report readiness. the lock alone
		// also covers startup and the wait for approval.
		if p.Publisher == "" {
			p.Ready = 0
			if p.State != "pending approval" {
				p.State = "starting"
			}
		} else if !p.LeaseExpiresAt.After(time.Now()) {
			p.State, p.Ready = "lease expired", 0
		}
		processes = append(processes, p)
	}
	return processes, nil
}

func (h Host) Status(ctx context.Context) (status HostStatus, result error) {
	files, err := h.files()
	if err != nil {
		return HostStatus{}, err
	}
	lock, err := files.Lock(ctx, "pair.lock")
	if err != nil {
		return HostStatus{}, err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	p, err := h.saved(files)
	if err != nil {
		return HostStatus{}, err
	}
	if err := p.checkKey(files); err != nil {
		return HostStatus{}, err
	}
	processes, err := hostProcesses(files)
	return HostStatus{Name: h.Name, Team: p.Team, Server: p.Server, Fingerprint: p.Fingerprint, Processes: processes}, err
}

func (h Host) Unpair(ctx context.Context) (result error) {
	files, err := h.files()
	if err != nil {
		return err
	}
	lock, err := files.Lock(ctx, "pair.lock")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	if _, err := h.saved(files); err != nil {
		return err
	}
	processes, err := hostProcesses(files)
	if err != nil {
		return err
	}
	if len(processes) != 0 {
		return ErrHostRunning
	}
	// remove the signing capability first. interrupted cleanup can be retried
	// and a new pairing can never pick up the previous installation key.
	if err := files.Remove("installation.key"); err != nil {
		return err
	}
	return files.Remove("installation.json")
}

type hostTracker struct {
	lock    *state.Lock
	updates chan HostProcess
	done    chan error
}

func (h Host) track(ctx context.Context, r *IntegrationRuntime) (tracker *hostTracker, result error) {
	files, err := h.files()
	if err != nil {
		return nil, err
	}
	lock, err := files.Lock(ctx, "pair.lock")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := lock.Close(); err != nil {
			result = errors.Join(result, err)
			if tracker != nil {
				result = errors.Join(result, tracker.close())
				tracker = nil
			}
		}
	}()
	p, err := h.saved(files)
	if err != nil {
		return nil, err
	}
	if r.Control == nil || p.Setup.Reference != r.Reference || p.Server != r.Control.ControlURL() {
		return nil, ErrHostConflict
	}
	if err := p.checkKey(files); err != nil {
		return nil, err
	}
	if _, err := hostProcesses(files); err != nil {
		return nil, err
	}
	base := "process-" + rand.Text()
	owner, err := files.TryLock(base + ".lock")
	if err != nil {
		return nil, err
	}
	// coalesce health changes without blocking lease renewal on a disk sync.
	t := &hostTracker{owner, make(chan HostProcess, 1), make(chan error, 1)}
	go func() {
		var err error
		for next := range t.updates {
			var data []byte
			if data, err = json.Marshal(next); err == nil {
				err = files.Write(base+".json", data)
			}
			if err != nil {
				// a failed update must not leave an earlier ready observation.
				err = errors.Join(err, files.Remove(base+".json"))
			}
		}
		t.done <- err
	}()
	observe := r.Observe
	r.trackLease = true
	var last HostProcess
	r.Observe = func(s IntegrationStatus) {
		if observe != nil {
			observe(s)
		}
		if next := hostProcess(s); next != last && s != (IntegrationStatus{}) {
			last = next
			select {
			case <-t.updates:
			default:
			}
			t.updates <- next
		}
	}
	return t, nil
}

func (t *hostTracker) close() error {
	close(t.updates)
	return errors.Join(<-t.done, t.lock.Close())
}
