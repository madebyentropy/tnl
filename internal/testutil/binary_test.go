package testutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyExecutableCreatesAnIndependentPrivateExecutable(t *testing.T) {
	directory := t.TempDir()
	source, target := filepath.Join(directory, "source"), filepath.Join(directory, "copy")
	if err := os.WriteFile(source, []byte("fixture"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := copyExecutable(source, target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("changed"), 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(source)
	if err != nil || string(data) != "fixture" {
		t.Fatal("copy modified the shared binary", string(data), err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("test executable is not private", info, err)
	}
	if err := copyExecutable(source, target); err == nil {
		t.Fatal("overwrote an existing executable")
	}
	if err := copyExecutable(filepath.Join(directory, "missing"), filepath.Join(directory, "other")); err == nil {
		t.Fatal("ignored a missing prepared executable")
	}
}
