package init

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/naming"
	"go.yaml.in/yaml/v3"
)

// DetectionError contains an authored explanation and approved project-relative
// facts. callers may present Message without exposing arbitrary error causes.
type DetectionError struct {
	Message string
	Cause   error
}

func (e *DetectionError) Error() string { return e.Message }
func (e *DetectionError) Unwrap() error { return e.Cause }

func validateInitService(service string) error {
	if !naming.ValidServiceName(service) {
		return &DetectionError{Message: "Choose a lowercase DNS-safe service name with --service."}
	}
	return nil
}

func selectInitService(plan *Plan) error {
	if plan.Service != "" {
		if err := validateInitService(plan.Service); err != nil {
			return err
		}
	}
	if plan.GeneratedAppService && (len(plan.NewConfiguration) != 0 || plan.Service == "app") {
		return nil
	}
	project, known := staticInitProject(plan.ConfigurationPath)
	if !known {
		if plan.Service == "" {
			plan.serviceActions = []string{"The app service depends on evaluated configuration. Select it explicitly:", "tnl init --service NAME"}
		}
		return nil
	}
	plan.servicesKnown = true
	resolved, err := config.ResolveDeployment(project, "local")
	if err != nil {
		// generation owns validation and its diagnostics; do not make an
		// integration edit based on incomplete configuration.
		plan.serviceActions = []string{"Check the local app service in the project configuration, then run tnl init again."}
		return nil
	}
	var names []string
	for name, service := range resolved.Services {
		if config.TargetType(service) == "app" && config.Protocol(service) == "http" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	plan.serviceNames = names
	if plan.Service != "" {
		if !slices.Contains(names, plan.Service) {
			return &DetectionError{Message: fmt.Sprintf("Service %q is not a local HTTP app service. Check the project configuration and run tnl init --service NAME.", plan.Service)}
		}
		return nil
	}
	switch len(names) {
	case 0:
		plan.serviceActions = []string{"Declare a local HTTP app service in the project configuration, then run tnl init again."}
	case 1:
		plan.Service = names[0]
	default:
		plan.serviceActions = []string{"Choose the app service for this directory: " + strings.Join(names, ", ") + ".", "tnl init --service NAME"}
	}
	return nil
}

func staticInitProject(path string) (config.Project, bool) {
	if filepath.Ext(path) != ".ts" {
		document, err := config.LoadDocument(path)
		if err != nil || document.TNL == nil {
			return config.Project{}, false
		}
		return *document.TNL, true
	}
	source, err := readInitFile(path)
	if err != nil {
		return config.Project{}, false
	}
	syntax, ok := parseConfigSyntax(source, path)
	if !ok {
		return config.Project{}, false
	}
	open, ok := syntax.projectObject()
	if !ok {
		return config.Project{}, false
	}
	members, ok := syntax.members(open)
	if !ok {
		return config.Project{}, false
	}
	value := map[string]any{}
	if member, found := members["environments"]; found {
		literal, ok := syntax.literal(member)
		if !ok {
			return config.Project{}, false
		}
		value["environments"] = literal
	}
	data, err := json.Marshal(value)
	if err != nil {
		return config.Project{}, false
	}
	var project config.Project
	if json.Unmarshal(data, &project) != nil {
		return config.Project{}, false
	}
	return project, true
}

// factories can select different services for each invocation. only inspect
// object exports here, never execute or infer factory results.
func (s *configSyntax) projectObject() (int, bool) {
	export, ok := s.defaultExport()
	if !ok {
		return 0, false
	}
	define, _ := s.imported("@madebyentropy/tnl/config", "defineConfig")
	export = s.unwrap(export)
	if define != "" && s.text(export.start) == define && s.text(export.start+1) == "(" && s.tokens[export.start+1].close == export.end-1 {
		export = s.unwrap(configRange{export.start + 2, export.end - 1})
	}
	return export.start, s.text(export.start) == "{" && s.tokens[export.start].close == export.end-1
}

func (s *configSyntax) literal(r configRange) (any, bool) {
	r = s.unwrap(r)
	if r.start >= r.end {
		return nil, false
	}
	if r.end == r.start+1 {
		switch s.text(r.start) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
		if value := configString(s.text(r.start)); value != "" || s.text(r.start) == `""` || s.text(r.start) == "''" {
			return value, true
		}
		if value, err := strconv.ParseFloat(s.text(r.start), 64); err == nil {
			return value, true
		}
	}
	if s.text(r.start) == "[" && s.tokens[r.start].close == r.end-1 {
		var values []any
		for i := r.start + 1; i < r.end-1; {
			start := i
			for i < r.end-1 && s.text(i) != "," {
				i = s.next(i)
			}
			value, ok := s.literal(configRange{start, i})
			if !ok {
				return nil, false
			}
			values = append(values, value)
			i++
		}
		return values, true
	}
	if s.text(r.start) != "{" || s.tokens[r.start].close != r.end-1 {
		return nil, false
	}
	members, ok := s.members(r.start)
	if !ok {
		return nil, false
	}
	object := map[string]any{}
	for name, member := range members {
		value, ok := s.literal(member)
		if !ok {
			return nil, false
		}
		object[name] = value
	}
	return object, true
}

func workspaceActions(root string, document packageDocument) ([]string, error) {
	var patterns []string
	if len(document.Workspaces) != 0 && string(document.Workspaces) != "null" {
		if json.Unmarshal(document.Workspaces, &patterns) != nil {
			var workspace struct{ Packages []string }
			if json.Unmarshal(document.Workspaces, &workspace) == nil {
				patterns = workspace.Packages
			}
		}
	}
	pnpmPath := filepath.Join(root, "pnpm-workspace.yaml")
	if data, err := readInitFile(pnpmPath); err == nil {
		var workspace struct {
			Packages []string `yaml:"packages"`
		}
		if err := yaml.Unmarshal(data, &workspace); err != nil {
			return nil, fmt.Errorf("read pnpm-workspace.yaml: %w", err)
		}
		patterns = append(patterns, workspace.Packages...)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if len(patterns) == 0 {
		return nil, nil
	}
	command := strings.Fields(document.Scripts["dev"])
	if len(command) != 0 && (command[0] == "vite" || command[0] == "next" || detectAPIServer(document) != "" && startsAPIServer(document.Scripts["dev"])) {
		return nil, nil
	}
	actions := []string{"This is a workspace root. Initialize the app from its own directory; no files were changed."}
	var candidates []string
	for _, pattern := range patterns {
		if filepath.IsAbs(pattern) || strings.HasPrefix(pattern, "!") || strings.Contains(pattern, "..") || strings.Contains(pattern, "node_modules") {
			continue
		}
		matches, _ := filepath.Glob(filepath.Join(root, pattern, "package.json"))
		for _, path := range matches {
			if len(candidates) >= 32 {
				break
			}
			var candidate packageDocument
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || !safeProjectTypeParents(root, path) {
				continue
			}
			data, err := readInitFile(path)
			if err != nil || json.Unmarshal(data, &candidate) != nil {
				continue
			}
			if candidate.Scripts["dev"] != "" {
				candidates = append(candidates, RelativePath(root, filepath.Dir(path)))
			}
		}
	}
	slices.Sort(candidates)
	candidates = slices.Compact(candidates)
	for _, directory := range candidates {
		actions = append(actions, "tnl --cwd "+shellArgument(directory)+" init")
	}
	if len(candidates) == 0 {
		actions = append(actions, "tnl --cwd PATH_TO_APP init")
	}
	return actions, nil
}

func shellArgument(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\r\n'\"\\$`;&|<>()*?[]{}!") {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
