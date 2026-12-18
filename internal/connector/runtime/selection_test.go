package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"
)

type jobBackend struct{ fixtureBackend }

func (b *jobBackend) Connect(ctx context.Context, key string) (Connection, error) {
	if key != "database@p-abcdefghijkl" {
		return Connection{}, ErrInvalid
	}
	return b.fixtureBackend.Connect(ctx, "database")
}

func (b *jobBackend) SnapshotFor(key, assertion string) (Prepared, error) {
	if key != "database@p-abcdefghijkl" {
		return Prepared{}, ErrInvalid
	}
	p, err := b.fixtureBackend.SnapshotFor("database", assertion)
	p.Connection.Publisher = "p-abcdefghijkl"
	return p, err
}

func TestJobOwnerPinsEveryBorrower(t *testing.T) {
	const publisher = "p-abcdefghijkl"
	scope := fixtureScope(t)
	scope.Workload, scope.Deployment = "deploy", "production"
	directory, err := NewDirectory(scope.Directory)
	if err != nil {
		t.Fatal(err)
	}
	backend := &jobBackend{fixtureBackend{deadline: time.Now().Add(time.Hour)}}
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	go func() {
		err := Serve(ctx, scope, directory, "/test/tnl", OwnerConfig{Backend: backend, Publisher: publisher}, writer)
		_ = writer.CloseWithError(err)
		done <- err
	}()
	var status Status
	if err := json.NewDecoder(reader).Decode(&status); err != nil || status.Publisher != publisher {
		t.Fatal("ready owner lost the requested publisher", err)
	}
	handle, err := ReadHandle(status.ConnectionHandle)
	if err != nil || handle.Publisher != publisher {
		t.Fatal("borrowed handle lost its pin", err)
	}
	req := Request{Schema: 1, Directory: scope.Directory, ConfigDigest: scope.ConfigDigest, Service: "database"}
	for _, op := range []string{"prepare", "prepared"} {
		for _, selected := range []string{"", publisher, "p-abcdefghijkm"} {
			req.Publisher = selected
			var result Prepared
			err := Call(ctx, status.ConnectionHandle, op, req, &result)
			if selected == "p-abcdefghijkm" {
				if !errors.Is(err, ErrConfigurationConflict) || result.Connection.Port != 0 {
					t.Fatal("borrower escaped the job's publisher", op, err)
				}
			} else if err != nil || result.Connection.Publisher != publisher {
				t.Fatal("borrower lost the job's publisher", op, err)
			}
		}
	}
	if backend.credential.Load() != 2 {
		t.Fatal("snapshot read or conflicting selection started a connection")
	}
	req.Publisher = ""
	foreign := handle
	foreign.Key = "another job"
	if _, err := Snapshot(ctx, status.ConnectionHandle, "prepare", req, &foreign); !errors.Is(err, ErrUnauthorized) || backend.credential.Load() != 2 {
		t.Fatal("a replacement job capability reached preparation", err)
	}
}

func TestBorrowedConnectionChecksCapturedProjectAndDeploymentBeforePreparation(t *testing.T) {
	scope := fixtureScope(t)
	scope.TeamID, scope.TeamName, scope.Deployment = "tm_selected", "acme", "production"
	directory, err := NewDirectory(scope.Directory)
	if err != nil {
		t.Fatal(err)
	}
	backend := &fixtureBackend{deadline: time.Now().Add(time.Hour)}
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer func() { cancel(); <-done }()
	go func() { done <- Serve(ctx, scope, directory, "/test/tnl", OwnerConfig{Backend: backend}, writer) }()
	var status Status
	if err := json.NewDecoder(reader).Decode(&status); err != nil {
		t.Fatal(err)
	}
	for _, selection := range []ProjectDeploymentSelection{
		{Project: "other/project-test", Name: "production"},
		{Project: "acme/other", Name: "production"},
		{Project: "acme/project-test", Name: "staging"},
		{Project: "acme/project-test", Name: ""},
		{Project: "project-test", Name: "production"},
	} {
		request := Request{Schema: 1, Directory: scope.Directory, ConfigDigest: scope.ConfigDigest, Service: "database", Selection: &selection}
		if err := Call(ctx, status.ConnectionHandle, "prepare", request, new(Prepared)); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("borrowed connection accepted another selection", err)
		}
	}
	if backend.credential.Load() != 0 {
		t.Fatal("a rejected selection started visitor work")
	}
	for _, project := range []string{"acme/project-test", "tm_selected/project-test"} {
		request := Request{Schema: 1, Directory: scope.Directory, ConfigDigest: scope.ConfigDigest, Service: "database", Selection: &ProjectDeploymentSelection{Project: project, Name: "production"}}
		if err := Call(ctx, status.ConnectionHandle, "prepare", request, new(Prepared)); err != nil {
			t.Fatal("matching borrowed selection was rejected", err)
		}
	}
}
