package main

import (
	"fmt"
	"path/filepath"
	"slices"
)

type commandBuild struct {
	name, source string
	flags        []string
}

// commandBuilds owns consumer instrumentation and required fixture executables.
// ordinary daemon tests retain their lazy binary fixtures; shared builds supply all.
func commandBuilds(plan testCommand, shared bool) []commandBuild {
	var commands []commandBuild
	for _, packagePath := range plan.packages {
		switch filepath.Clean(packagePath) {
		case "cmd/tnl":
			commands = append(commands, commandBuild{"tnl", "./cmd/tnl", nil})
		case "tests/integration/connector":
			commands = append(commands, commandBuild{"tnl-race", "./cmd/tnl", plan.buildFlags})
		case "internal/daemon":
			if shared {
				commands = append(commands,
					commandBuild{"tnl", "./cmd/tnl", nil},
					commandBuild{"tnld", "./cmd/tnld", nil},
					commandBuild{"compose-publisher", "./tests/integration/fixtures/compose-publisher", nil})
			}
		}
	}
	slices.SortFunc(commands, func(a, b commandBuild) int {
		// preserve the CLI-first order used by the fixture build.
		order := map[string]int{"tnl": 0, "tnl-race": 1, "tnld": 2, "compose-publisher": 3}
		return order[a.name] - order[b.name]
	})
	return slices.CompactFunc(commands, func(a, b commandBuild) bool { return a.name == b.name })
}

func commandArguments(plan testCommand, directory string, shared bool) ([]string, error) {
	var arguments []string
	cli := ""
	for _, packagePath := range plan.packages {
		switch filepath.Clean(packagePath) {
		case "cmd/tnl":
			if cli != "" && cli != "tnl" {
				return nil, fmt.Errorf("test consumers require different CLI instrumentation")
			}
			cli = "tnl"
		case "tests/integration/connector":
			if cli != "" && cli != "tnl-race" {
				return nil, fmt.Errorf("test consumers require different CLI instrumentation")
			}
			cli = "tnl-race"
		case "internal/daemon":
			if shared {
				arguments = append(arguments, "-tnl-prebuilt-binary-directory="+directory)
			}
		}
	}
	if cli != "" {
		arguments = append(arguments, "-tnl-cli-binary="+filepath.Join(directory, cli))
	}
	return arguments, nil
}
