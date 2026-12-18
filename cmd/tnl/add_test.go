package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/config"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestAddLocalWithoutLogin(t *testing.T) {
	dir := t.TempDir()
	var out, prompts bytes.Buffer
	a := commandApp{flags: &cli{Cwd: dir}, out: &out, errOut: &prompts}
	if err := a.addService(t.Context(), strings.NewReader("1\nPostgreSQL\nlocalhost:5432\n1\norders\n1\n")); err != nil {
		t.Fatal(err, prompts.String())
	}
	path := filepath.Join(dir, "tnl.yml")
	doc, err := config.LoadDocument(path)
	if err != nil || doc.TNL.Environments["local"].Services["orders"].Postgres == nil ||
		!strings.Contains(out.String(), "tnl generate") || strings.Contains(out.String(), "Service name") {
		t.Fatal(err, out.String())
	}
	before, _ := os.ReadFile(path)
	if err := a.addService(t.Context(), strings.NewReader("1\nHTTP\nhttp://localhost:3000\n1\norders\n")); err == nil {
		t.Fatal("accepted a duplicate name or ignored cancellation")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("canceled add changed the file")
	}
}

func TestAddManualAWSWithoutProfile(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		kind, answers, protocol string
	}{
		{"2", "orders\n1\n2\n2\n", "postgres"},
		{"1", "orders\n2\n1\n", "mysql"},
		{"3", "my-cluster\n1\n", "kubernetes"},
	} {
		var prompts bytes.Buffer
		q := setupQuestions{bufio.NewScanner(strings.NewReader(tc.kind + "\n2\n" + tc.answers)), &prompts}
		spec := controlv1.IntegrationSpec{Name: "production", Provider: "aws", AccountId: "123456789012", Region: "us-west-2"}
		protocol, target, err := q.target(t.Context(), spec, addCommand{})
		if err != nil || protocol != tc.protocol || target.Region != nil || target.Address != nil {
			t.Fatal(err, protocol, prompts.String())
		}
		switch protocol {
		case "postgres":
			if *target.RDSCluster != "orders" || *target.Endpoint != "reader" || !target.TLS.AllowClassical {
				t.Fatal("lost reader or target TLS choice")
			}
		case "mysql":
			if *target.RDSInstance != "orders" || target.TLS != nil {
				t.Fatal("lost instance or changed hybrid default")
			}
		case "kubernetes":
			if *target.EKS != "my-cluster" || target.TLS != nil {
				t.Fatal("lost EKS selector or overrode discovered trust")
			}
		}
		// a generated integration has no account yet. the resource identifier
		// follows the target choice immediately, with no profile selection.
		spec.AccountId, spec.Region = "", ""
		prompts.Reset()
		q.input = bufio.NewScanner(strings.NewReader(tc.kind + "\n" + tc.answers))
		offline, manual, err := q.target(t.Context(), spec, addCommand{})
		if err != nil || offline != protocol || !reflect.DeepEqual(manual, target) || strings.Contains(prompts.String(), "AWS profile") {
			t.Fatal("offline target differs from manual selection", err, prompts.String())
		}
	}
}
