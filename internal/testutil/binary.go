package testutil

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// the harness checks provenance and hashes before supplying this directory.
// tests still get their own executable copy and own its subprocess lifecycle.
var prebuiltBinaryDirectory = flag.String("tnl-prebuilt-binary-directory", "", "checked native fixture executables prepared by testharness")

func CopyPrebuiltBinary(t testing.TB, output, commandPackage string) bool {
	t.Helper()
	if *prebuiltBinaryDirectory == "" {
		return false
	}
	names := map[string]string{
		"./cmd/tnl": "tnl", "./cmd/tnld": "tnld",
		"./tests/integration/fixtures/compose-publisher": "compose-publisher",
	}
	name, ok := names[commandPackage]
	if !ok {
		t.Fatalf("no prepared binary for %s", commandPackage)
	}
	if err := copyExecutable(filepath.Join(*prebuiltBinaryDirectory, name), output); err != nil {
		t.Fatalf("copy prepared %s: %v", commandPackage, err)
	}
	return true
}

func copyExecutable(source, destination string) (result error) {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	defer func() {
		if err := output.Close(); result == nil {
			result = err
		}
	}()
	_, result = io.Copy(output, input)
	return result
}
