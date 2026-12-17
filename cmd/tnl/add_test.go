package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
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
		input, protocol string
	}{
		{"2\n2\norders\n1\n2\n2\n", "postgres"},
		{"1\n2\norders\n2\n1\n", "mysql"},
		{"3\n2\nmy-cluster\n1\n", "kubernetes"},
	} {
		var prompts bytes.Buffer
		q := setupQuestions{bufio.NewScanner(strings.NewReader(tc.input)), &prompts}
		protocol, target, err := q.target(t.Context(), controlv1.IntegrationSpec{Name: "production", Provider: "aws"}, addCommand{})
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
	}
}
