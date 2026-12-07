package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// a build is a same-checkout input, not a cache hit or a saved test result.
// consumers retain their own selection, tier, services, deadlines, and cleanup.
type testBuild struct {
	Schema      int                  `json:"schema"`
	Revision    string               `json:"revision"`
	Root        string               `json:"root"`
	Go          string               `json:"go"`
	OS          string               `json:"os"`
	Arch        string               `json:"arch"`
	Flags       []string             `json:"flags"`
	Environment map[string]string    `json:"environment"`
	Tests       []builtTest          `json:"tests"`
	Commands    map[string]buildFile `json:"commands"`
}

type buildFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type builtTest struct {
	Package string    `json:"package"`
	File    buildFile `json:"file"`
}

func buildEnvironment() map[string]string {
	values := map[string]string{}
	for _, name := range []string{"GOFLAGS", "CGO_ENABLED", "GOOS", "GOARCH", "GOAMD64", "GOARM64", "GOEXPERIMENT"} {
		values[name] = os.Getenv(name)
	}
	return values
}

func buildRevision(ctx context.Context, root string) (string, error) {
	command := exec.CommandContext(ctx, "git", "status", "--porcelain", "--untracked-files=normal")
	command.Dir = root
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("inspect test build sources: %w", err)
	}
	if len(bytes.TrimSpace(output)) != 0 {
		return "", errors.New("test build reuse requires a clean checkout; commit source changes first")
	}
	command = exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	command.Dir = root
	output, err = command.Output()
	if err != nil {
		return "", fmt.Errorf("read test build revision: %w", err)
	}
	return strings.TrimSpace(string(output)), nil
}

func prepareTestBuild(ctx context.Context, root, directory string, command []string) (retErr error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return err
	}
	revision, err := buildRevision(ctx, root)
	if err != nil {
		return err
	}
	plan, err := parseTestCommand(command)
	if err != nil {
		return err
	}
	// never overwrite a previous build or silently accept a partial producer.
	if err := os.Mkdir(directory, 0o755); err != nil {
		return fmt.Errorf("create test build directory: %w", err)
	}
	complete := false
	defer func() {
		if !complete {
			retErr = errors.Join(retErr, os.RemoveAll(directory))
		}
	}()
	manifest := testBuild{Schema: 1, Revision: revision, Root: root, Go: runtime.Version(),
		OS: runtime.GOOS, Arch: runtime.GOARCH, Flags: plan.buildFlags, Environment: buildEnvironment(), Commands: map[string]buildFile{}}
	for index, packagePath := range plan.packages {
		file := fmt.Sprintf("package-%d.test", index)
		arguments := append([]string{"test", "-c", "-buildvcs=false", "-o", filepath.Join(directory, file)}, plan.buildFlags...)
		if err := runBuild(ctx, root, append(arguments, packagePath)); err != nil {
			return err
		}
		record, err := recordBuildFile(directory, file)
		if err != nil {
			return err
		}
		manifest.Tests = append(manifest.Tests, builtTest{Package: filepath.Clean(packagePath), File: record})
	}
	type commandBuild struct {
		name, source string
		flags        []string
	}
	var commands []commandBuild
	for _, packagePath := range plan.packages {
		switch filepath.Clean(packagePath) {
		case "cmd/tnl":
			commands = append(commands, commandBuild{"tnl", "./cmd/tnl", nil})
		case "tests/integration/connector":
			commands = append(commands, commandBuild{"tnl-race", "./cmd/tnl", plan.buildFlags})
		case "internal/daemon":
			for _, name := range []string{"tnl", "tnld"} {
				commands = append(commands, commandBuild{name, "./cmd/" + name, nil})
			}
			commands = append(commands, commandBuild{"compose-publisher", "./tests/integration/fixtures/compose-publisher", nil})
		}
	}
	for _, selected := range commands {
		arguments := append([]string{"build", "-buildvcs=false", "-o", filepath.Join(directory, selected.name)}, selected.flags...)
		if err := runBuild(ctx, root, append(arguments, selected.source)); err != nil {
			return err
		}
		record, err := recordBuildFile(directory, selected.name)
		if err != nil {
			return err
		}
		manifest.Commands[selected.name] = record
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, "build.json"), append(data, '\n'), 0o444); err != nil {
		return err
	}
	complete = true
	return nil
}

func recordBuildFile(directory, name string) (buildFile, error) {
	file, err := os.Open(filepath.Join(directory, name))
	if err != nil {
		return buildFile{}, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return buildFile{}, err
	}
	if err := os.Chmod(file.Name(), 0o555); err != nil {
		return buildFile{}, err
	}
	return buildFile{Path: name, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func checkedBuildFile(directory string, file buildFile) (string, error) {
	if file.Path == "" || filepath.Base(file.Path) != file.Path || file.Path == "." || len(file.SHA256) != 64 {
		return "", errors.New("invalid test build file")
	}
	path := filepath.Join(directory, file.Path)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("test build files must be regular files")
	}
	actual, err := recordBuildFile(directory, file.Path)
	if err != nil {
		return "", err
	}
	if actual.SHA256 != file.SHA256 {
		return "", fmt.Errorf("test build checksum mismatch: %s", file.Path)
	}
	return path, nil
}

func reuseTestBuild(ctx context.Context, root, directory string, command []string) (*preparedTests, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	plan, err := parseTestCommand(command)
	if err != nil {
		return nil, err
	}
	revision, err := buildRevision(ctx, root)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(directory, "build.json"))
	if err != nil {
		return nil, fmt.Errorf("read test build manifest: %w", err)
	}
	if len(data) > 1<<20 {
		return nil, errors.New("test build manifest exceeds 1 MiB")
	}
	var manifest testBuild
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("test build manifest must contain one JSON value")
	}
	// fixture helpers use runtime.Caller paths embedded by the compiler.
	// a different checkout location needs its own build, even at the same revision.
	if manifest.Schema != 1 || manifest.Revision != revision || manifest.Root != root ||
		manifest.Go != runtime.Version() || manifest.OS != runtime.GOOS || manifest.Arch != runtime.GOARCH ||
		!slices.Equal(manifest.Flags, plan.buildFlags) || !maps.Equal(manifest.Environment, buildEnvironment()) {
		return nil, errors.New("test build does not match this checkout, toolchain, platform, or instrumentation")
	}
	prepared := &preparedTests{plan: plan, arguments: slices.Clone(plan.arguments)}
	seen := map[string]builtTest{}
	for _, test := range manifest.Tests {
		if _, exists := seen[test.Package]; exists {
			return nil, errors.New("duplicate test build package")
		}
		seen[test.Package] = test
	}
	for _, packagePath := range plan.packages {
		selected, exists := seen[filepath.Clean(packagePath)]
		if !exists {
			return nil, fmt.Errorf("test build has no executable for %s; rebuild it instead of falling back", packagePath)
		}
		path, err := checkedBuildFile(directory, selected.File)
		if err != nil {
			return nil, err
		}
		prepared.binaries = append(prepared.binaries, testBinary{path: path, directory: filepath.Join(root, packagePath)})
	}
	for _, packagePath := range plan.packages {
		var cli string
		switch filepath.Clean(packagePath) {
		case "cmd/tnl":
			cli = "tnl"
		case "tests/integration/connector":
			cli = "tnl-race"
		case "internal/daemon":
			for _, name := range []string{"tnl", "tnld", "compose-publisher"} {
				file, exists := manifest.Commands[name]
				if !exists || file.Path != name {
					return nil, fmt.Errorf("test build is missing %s", name)
				}
				if _, err := checkedBuildFile(directory, file); err != nil {
					return nil, err
				}
			}
			prepared.arguments = append(prepared.arguments, "-tnl-prebuilt-binary-directory="+directory)
		}
		if cli != "" {
			file, exists := manifest.Commands[cli]
			if !exists {
				return nil, errors.New("test build is missing its CLI")
			}
			path, err := checkedBuildFile(directory, file)
			if err != nil {
				return nil, err
			}
			prepared.arguments = append(prepared.arguments, "-tnl-cli-binary="+path)
			break
		}
	}
	return prepared, nil
}
