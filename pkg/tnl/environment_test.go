package tnl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalEnvironmentIsIndependentOfRemoteAuthority(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TNL_CONFIG", "")
	t.Setenv("TNL_TOKEN", "invalid")
	t.Setenv("TNL_CONNECTION_HANDLE", filepath.Join(root, "missing"))
	t.Setenv("TNL_STATE_DIR", filepath.Join(root, "state"))
	config := `{"version":1,"tnl":{"environments":{
		"local":{"services":{"orders":{"postgres":{"address":"127.0.0.1:5432","tls":{"hostname":"orders.local"}}}}},
		"production":{"via":"office","services":{"api":{"http":"https://api.example.test"}}}
	}}}`
	if err := os.WriteFile(filepath.Join(root, "tnl.json"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	services := map[string]string{"orders": "postgres", "api": "http"}
	env, err := OpenEnvironment(t.Context(), "local", EnvironmentOptions{Directory: root, Services: services, Binary: "/absent/tnl"})
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	services["orders"] = "mysql"
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := env.Connect(ctx, "orders"); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled preparation succeeded", err)
	}
	db, err := env.Connect(t.Context(), "orders")
	if err != nil || db.Protocol != "postgres" || db.Address() != "127.0.0.1:5432" || db.TLS == nil || db.TLS.ServerName != "orders.local" || db.TLS.InsecureSkipVerify || db.TransportID == "" {
		t.Fatal("local connection lost its captured protocol or target trust", err)
	}
	if _, err := env.Connect(t.Context(), "orders", ConnectOptions{Publisher: "p-abcdefghijkl"}); err == nil {
		t.Fatal("local connection accepted a publisher")
	}
	if _, err := env.Connect(t.Context(), "api"); err == nil {
		t.Fatal("local connection fell back to production")
	}
	if err := env.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("local connection opened client state", err)
	}
}
