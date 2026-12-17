package certificatestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sync"

	json "encoding/json/v2"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// Records owns complete, durable snapshots. an empty revision means absent
// on load. a stale write or duplicate create returns ErrRecordChanged.
// implementations must never log data or retain the caller's buffer.
type Records interface {
	Load(ctx context.Context, key string, limit int64) (data []byte, revision string, err error)
	Create(ctx context.Context, key string, data []byte) error
	Replace(ctx context.Context, key, revision string, data []byte) error
}

var ErrRecordChanged = errors.New("certificate record changed during publication")

type sharedRecord struct {
	Records
	key, assignment  string
	suppliedHostname string
	// remember the exact failed order before asking to replace it. another
	// publisher can have promoted or replaced it during the control call.
	mu       sync.Mutex
	observed string
}

func (r *sharedRecord) observe(revision string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observed = revision
}

func (r *sharedRecord) matches(revision string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return revision != "" && r.observed == revision
}

// NewShared opens a per-run handle. the assignment survives publisher
// replacement, but a new assignment cannot inherit the old one's material.
func NewShared(records Records, server, team, assignment string, plan controlv1.CertificatePlan) (*CertificateCache, error) {
	if records == nil || !opaqueid.Valid(team, opaqueid.TeamPrefix) || !opaqueid.Valid(assignment, opaqueid.IntegrationAssignmentPrefix) {
		return nil, ErrPublisherStateConflict
	}
	cache, err := newCache(Scope{ControlURL: server, TeamID: team}, plan)
	if err != nil {
		return nil, err
	}
	identity, err := json.Marshal([]string{server, team, assignment, cache.planJSON})
	if err != nil {
		return nil, err
	}
	cache.shared = &sharedRecord{Records: records, key: certificateFilename(string(identity)), assignment: assignment}
	return cache, nil
}

// FileRecords uses the host's protected directory. hold the lock across
// compare and replacement only, never while obtaining a certificate.
type FileRecords struct{ Files Storage }

func (f FileRecords) Load(ctx context.Context, name string, limit int64) ([]byte, string, error) {
	data, found, err := f.Files.Read(ctx, name, limit)
	if err != nil || !found {
		clear(data)
		return nil, "", err
	}
	if err = f.Files.Sync(ctx, name); err != nil {
		clear(data)
		return nil, "", err
	}
	hash := sha256.Sum256(data)
	return data, hex.EncodeToString(hash[:]), nil
}

func (f FileRecords) Create(ctx context.Context, name string, data []byte) error {
	return f.store(ctx, name, "", data)
}

func (f FileRecords) Replace(ctx context.Context, name, revision string, data []byte) error {
	if revision == "" {
		return ErrRecordChanged
	}
	return f.store(ctx, name, revision, data)
}

func (f FileRecords) store(ctx context.Context, name, revision string, data []byte) (result error) {
	lock, err := f.Files.Lock(ctx, name+".lock")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	previous, actual, err := f.Load(ctx, name, maxCertificateFileBytes)
	clear(previous)
	if err != nil {
		return err
	}
	if actual != revision {
		return ErrRecordChanged
	}
	if err = f.Files.Write(ctx, name, data); err != nil {
		return err
	}
	return f.Files.Sync(ctx, name)
}

// a shared record commits its plan, key and issuance in one conditional
// write. only the local identity store has separate inventory and lock files.
type noLock struct{}

func (noLock) Close() error { return nil }

func (r *CertificateCache) lock(ctx context.Context, name string) (io.Closer, error) {
	if r.shared != nil {
		return noLock{}, context.Cause(ctx)
	}
	return r.files.Lock(ctx, name)
}

func (r *CertificateCache) syncRecord(ctx context.Context) error {
	if r.shared != nil {
		return context.Cause(ctx)
	}
	return r.files.Sync(ctx, certificateFilename(r.planJSON))
}
