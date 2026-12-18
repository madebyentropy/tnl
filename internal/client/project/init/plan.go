package init

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/failure"
)

// Plan records the detected project and the edits init can safely make.
// planning reads files but does not install dependencies or write project state.
type Plan struct {
	Root                 string
	PackageManager       string
	MissingPackages      []string
	RestoreDependencies  bool
	ConfigurationPath    string
	NewConfiguration     []byte
	Framework            string
	FrameworkPath        string
	FrameworkSource      []byte
	NewFrameworkConfig   []byte
	ServerPath           string
	ServerSource         []byte
	ServerReplacement    []byte
	Actions              []string
	InstallBlocked       bool
	GeneratedAppService  bool
	NeedsAppRegistration bool
	Service              string
	DevelopmentCommand   string
	Deferred             bool
	serviceActions       []string
	serviceExplicit      bool
	serviceNames         []string
	servicesKnown        bool
}

type packageDocument struct {
	Version              string            `json:"version"`
	PackageManager       string            `json:"packageManager"`
	Type                 string            `json:"type"`
	Workspaces           json.RawMessage   `json:"workspaces"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

// NewPlan uses actionForFailure only for recoverable detection diagnostics.
// the caller supplies their presentation; fatal errors retain their causes.
func NewPlan(ctx context.Context, cwd string, actionForFailure func(error) string) (Plan, error) {
	return NewPlanForService(ctx, cwd, "", actionForFailure)
}

// NewPlanForService selects an app explicitly when a project has several services.
func NewPlanForService(ctx context.Context, cwd, service string, actionForFailure func(error) string) (Plan, error) {
	if service != "" {
		if err := validateInitService(service); err != nil {
			return Plan{}, err
		}
	}
	root, err := initProjectRoot(ctx, cwd)
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{Root: root, ConfigurationPath: filepath.Join(root, "tnl.config.ts"), Service: service, serviceExplicit: service != ""}
	packagePath := filepath.Join(root, "package.json")
	var packageConfig packageDocument
	packageFound := false
	if data, readErr := readInitFile(packagePath); readErr == nil {
		packageFound = true
		if err := json.Unmarshal(data, &packageConfig); err != nil {
			return Plan{}, fmt.Errorf("read package.json: %w", err)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return Plan{}, readErr
	}
	if actions, err := workspaceActions(root, packageConfig); err != nil {
		return Plan{}, err
	} else if len(actions) != 0 {
		plan.Deferred, plan.Actions = true, actions
		return plan, nil
	}
	plan.PackageManager, err = detectPackageManager(ctx, root, packageConfig.PackageManager)
	if err != nil {
		plan.InstallBlocked = true
		plan.Actions = append(plan.Actions, actionForFailure(failure.Wrap("select package manager", failure.InitPackageManager, err)))
		var selection *DetectionError
		if errors.As(err, &selection) {
			plan.Actions = append(plan.Actions, selection.Message)
		}
	}
	if packageConfig.Scripts["dev"] != "" {
		plan.DevelopmentCommand = developmentCommand(plan.PackageManager)
	}
	plan.Framework, err = detectFramework(root, packageConfig)
	frameworkUnclear := err != nil
	if frameworkUnclear {
		plan.Actions = append(plan.Actions, actionForFailure(failure.Wrap("detect framework", failure.InitFramework, err)))
		var selection *DetectionError
		if errors.As(err, &selection) {
			plan.Actions = append(plan.Actions, selection.Message)
		}
	}
	if plan.InstallBlocked || frameworkUnclear {
		plan.Actions = append(plan.Actions, "tnl init")
	}
	apiKind := detectAPIServer(packageConfig)
	if apiKind != "" && plan.Framework == "vite" && startsAPIServer(packageConfig.Scripts["dev"]) {
		plan.Framework = ""
	}
	if plan.Framework != "" {
		if action, err := frameworkVersionAction(root, plan.Framework); err != nil {
			return Plan{}, err
		} else if action != "" {
			plan.Deferred = true
			plan.Actions = append(plan.Actions, action)
			return plan, nil
		}
	}

	existingConfigs := existingInitConfigs(root)
	if len(existingConfigs) == 0 {
		selection, err := clientproject.SelectProjectConfig(ctx, root, "", "", false)
		if err != nil {
			return Plan{}, err
		}
		if selection.Path != "" {
			existingConfigs = append(existingConfigs, selection.Path)
		}
	}
	if len(existingConfigs) > 1 {
		names := make([]string, len(existingConfigs))
		for i, path := range existingConfigs {
			names[i] = RelativePath(root, path)
		}
		return Plan{}, &DetectionError{Message: "Multiple project configuration files were found: " + strings.Join(names, ", ") + ". Keep the intended configuration, then run tnl init again."}
	}
	if len(existingConfigs) == 1 {
		plan.ConfigurationPath = existingConfigs[0]
		if filepath.Base(plan.ConfigurationPath) == "tnl.config.ts" {
			data, readErr := readInitFile(plan.ConfigurationPath)
			if readErr != nil {
				return Plan{}, readErr
			}
			plan.GeneratedAppService = bytes.Equal(data, initConfigSource("app"))
			if plan.GeneratedAppService && plan.Service == "" {
				plan.Service = "app"
			}
		}
	} else {
		if packageFound {
			if plan.Service == "" {
				plan.Service = "app"
			}
			plan.NewConfiguration = initConfigSource(plan.Service)
			plan.GeneratedAppService = true
		} else {
			plan.ConfigurationPath = filepath.Join(root, "tnl.yml")
			plan.NewConfiguration = []byte("version: 1\ntnl:\n  environments:\n    local:\n      services: {}\n")
			plan.Actions = append(plan.Actions, "Declare services in tnl.yml, then run:", "tnl generate")
		}
	}
	if packageFound && !frameworkUnclear {
		if err := selectInitService(&plan); err != nil {
			return Plan{}, err
		}
	}
	plan.NeedsAppRegistration = packageFound && !frameworkUnclear && plan.Framework == "" && apiKind == "" && plan.Service != ""
	if plan.NeedsAppRegistration {
		plan.Actions = append(plan.Actions, fmt.Sprintf("Prepare the app before startup with await tnl.prepare({ service: %q }), then await the returned handle's register(server) after the HTTP listener binds.", plan.Service))
	} else if packageFound && !frameworkUnclear && plan.Framework == "" && apiKind == "" {
		plan.Actions = append(plan.Actions, plan.serviceActions...)
	}

	if packageFound {
		for _, dependency := range initDependencies() {
			if !hasPackageDependency(packageConfig, dependency) {
				plan.MissingPackages = append(plan.MissingPackages, dependency)
			} else if _, found, err := installedPackage(root, dependency); err != nil {
				return Plan{}, err
			} else if !found && !(plan.PackageManager == "yarn" && usesYarnPnP(root)) {
				plan.RestoreDependencies = true
			}
		}
	}
	if plan.Framework != "" {
		if err := planFrameworkConfig(&plan, root); err != nil {
			return Plan{}, err
		}
	} else if apiKind != "" && !frameworkUnclear {
		if err := planAPIServer(&plan, root, apiKind, packageConfig); err != nil {
			return Plan{}, err
		}
	}
	return plan, nil
}

func initConfigSource(service string) []byte {
	key := service
	if service != "app" {
		key = strconv.Quote(service)
	}
	return []byte(fmt.Sprintf(`import { defineConfig } from "@madebyentropy/tnl/config";

export default defineConfig({
  feedback: true,
  environments: {
    local: {
      services: { %s: { http: { app: true }, public: true } },
    },
  },
});
`, key))
}

func frameworkConfigPaths(root, framework string) []string {
	extensions := []string{".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"}
	var paths []string
	for _, extension := range extensions {
		path := filepath.Join(root, framework+".config"+extension)
		if _, err := os.Lstat(path); err == nil {
			paths = append(paths, path)
		}
	}
	return paths
}

func planFrameworkConfig(plan *Plan, root string) error {
	paths := frameworkConfigPaths(root, plan.Framework)
	if len(paths) > 1 {
		plan.Actions = append(plan.Actions, fmt.Sprintf("Configure @madebyentropy/tnl/%s in the intended framework config; multiple files were found.", plan.Framework))
		return nil
	}
	if len(paths) == 0 {
		if len(plan.serviceActions) != 0 {
			plan.Actions = append(plan.Actions, plan.serviceActions...)
			return nil
		}
		plan.FrameworkPath = filepath.Join(root, plan.Framework+".config.ts")
		plan.NewFrameworkConfig = frameworkConfigSourceForService(plan.Framework, plan.Service)
		return nil
	}
	path := paths[0]
	plan.FrameworkPath = path
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		plan.Actions = append(plan.Actions, "The framework config is not a regular file; init will not replace it.", frameworkConfigAction(plan.Framework, filepath.Base(path)))
		return nil
	}
	data, err := readInitFile(path)
	if err != nil {
		return err
	}
	replacement, action := editFrameworkConfig(data, path, plan.Framework, plan.Service, plan.serviceExplicit)
	if action != "" {
		plan.Actions = append(plan.Actions, action, frameworkConfigAction(plan.Framework, filepath.Base(path)))
		return nil
	}
	if replacement != nil {
		if len(plan.serviceActions) != 0 {
			plan.Actions = append(plan.Actions, plan.serviceActions...)
			return nil
		}
		plan.FrameworkSource, plan.NewFrameworkConfig = data, replacement
	} else if plan.servicesKnown && len(plan.serviceActions) != 0 {
		syntax, _ := parseConfigSyntax(data, path)
		if selected := syntax.selectedService(plan.Framework); slices.Contains(plan.serviceNames, selected) {
			plan.Service = selected
		} else {
			plan.Actions = append(plan.Actions, plan.serviceActions...)
		}
	}
	return nil
}

func frameworkConfigSourceForService(framework, service string) []byte {
	options := ""
	if service != "" {
		options = fmt.Sprintf("{ service: %q }", service)
	}
	if framework == "next" {
		if options != "" {
			options = ", " + options
		}
		return []byte("import { withTnl } from \"@madebyentropy/tnl/next\";\n\nexport default withTnl({}" + options + ");\n")
	}
	return []byte("import { defineConfig } from \"vite\";\nimport tnl from \"@madebyentropy/tnl/vite\";\n\nexport default defineConfig({\n  plugins: [tnl(" + options + ")],\n});\n")
}

func developmentCommand(manager string) string {
	switch manager {
	case "pnpm":
		return "pnpm dev"
	case "yarn":
		return "yarn dev"
	case "bun":
		return "bun run dev"
	case "npm":
		return "npm run dev"
	default:
		return ""
	}
}

func frameworkConfigAction(framework, path string) string {
	if framework == "next" {
		return fmt.Sprintf("Update %s: import { withTnl } from \"@madebyentropy/tnl/next\" and ensure the default export is wrapped once with withTnl(...).", path)
	}
	return fmt.Sprintf("Update %s: import tnl from \"@madebyentropy/tnl/vite\" and include one tnl(...) call in plugins.", path)
}

func packageInstallCommand(manager string, packages []string) []string {
	switch manager {
	case "pnpm":
		return append([]string{"pnpm", "add", "--save-dev", "--reporter=silent"}, packages...)
	case "yarn":
		return append([]string{"yarn", "add", "--dev"}, packages...)
	case "npm":
		return append([]string{"npm", "install", "--save-dev", "--no-audit", "--no-fund", "--loglevel=error"}, packages...)
	case "bun":
		return append([]string{"bun", "add", "--dev"}, packages...)
	default:
		return nil
	}
}

func commandForRecommendation(manager string, packages []string) []string {
	switch manager {
	case "pnpm":
		return append([]string{"pnpm", "add", "--save-dev"}, packages...)
	case "yarn":
		return append([]string{"yarn", "add", "--dev"}, packages...)
	case "bun":
		return append([]string{"bun", "add", "--dev"}, packages...)
	case "npm":
		return append([]string{"npm", "install", "--save-dev"}, packages...)
	}
	return append([]string{"npm", "install", "--save-dev"}, packages...)
}

// Install describes what init would run or ask the user to run.
type Install struct {
	Command    string
	Manual     bool
	args       []string
	manualArgs []string
}

func (plan Plan) PackageInstall(noInstall bool) Install {
	if plan.InstallBlocked {
		return Install{}
	}
	if len(plan.MissingPackages) == 0 {
		if !plan.RestoreDependencies {
			return Install{}
		}
		manager := plan.PackageManager
		if manager == "" {
			manager = "npm"
		}
		args := []string{manager, "install"}
		return Install{Command: shellCommand(args), Manual: noInstall || plan.PackageManager == "", args: args, manualArgs: args}
	}
	args := packageInstallCommand(plan.PackageManager, plan.MissingPackages)
	manual := commandForRecommendation(plan.PackageManager, plan.MissingPackages)
	return Install{Command: shellCommand(manual), Manual: noInstall || args == nil, args: args, manualArgs: manual}
}

func (plan Plan) artifactRoot() string {
	if plan.ConfigurationPath == "" {
		return plan.Root
	}
	return filepath.Dir(plan.ConfigurationPath)
}

func shellCommand(arguments []string) string {
	quoted := make([]string, len(arguments))
	for i, argument := range arguments {
		quoted[i] = shellArgument(argument)
	}
	return strings.Join(quoted, " ")
}

// RelativePath names a file from the project root. Git may supply an ignore
// file on another volume, which requires its full path.
func RelativePath(root, path string) string {
	relative, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(relative)
}
