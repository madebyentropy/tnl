package main

import (
	"io"
	"testing"
	"time"
)

func TestDeploymentCredentialFlagsKeepCapabilitiesAndOriginalKeyExplicit(t *testing.T) {
	var flags cli
	parser := commandForTest(&flags, io.Discard)
	args := []string{"auth", "credential", "create", "backend", "--project-key", "shop", "--manage", "db", "--connect", "db", "--all-deployments", "--expires-in", "24h", "--idempotency-key", "original", "--team", "acme"}
	parsed, err := parser(args)
	if err != nil {
		t.Fatal(err)
	}
	value := flags.Auth.Credential.Create
	if commandID(parsed) != "auth credential create <name>" || len(value.Manage) != 1 || len(value.Connect) != 1 || !value.AllDeployments || value.ExpiresIn != 24*time.Hour || value.IdempotencyKey != "original" || value.Team != "acme" {
		t.Fatal("credential setup lost explicit intent")
	}
	for _, flag := range []string{"--publish=web", "--temporary=restricted"} {
		if _, err := parser(append(args, flag)); err == nil {
			t.Fatal("accepted retired credential option", flag)
		}
	}
}
