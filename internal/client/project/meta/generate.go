package meta

import (
	"context"
	"errors"
	"path/filepath"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/client/project/workloadmanifest"
	"github.com/madebyentropy/tnl/internal/failure"
)

// Generate writes portable artifacts, or compares them without writing when
// check is true. the caller evaluates the project with a zero installation salt.
func Generate(ctx context.Context, project clientproject.Project, directory string, check bool) error {
	return generate(ctx, project, directory, check, nil)
}

// GenerateWithOutcomes writes portable artifacts and local completion facts.
// it reports project-relative paths from the writers.
func GenerateWithOutcomes(ctx context.Context, project clientproject.Project) ([]ArtifactOutcome, error) {
	if canonical, err := filepath.EvalSymlinks(project.Root); err == nil {
		project.Root = canonical
	}
	var outcomes []ArtifactOutcome
	err := generate(ctx, project, GeneratedDirectoryName, false, &outcomes)
	if err == nil {
		err = writeCompletion(ctx, project, &outcomes)
	}
	for i := range outcomes {
		path, err := filepath.Rel(project.Root, outcomes[i].Path)
		if err != nil {
			return nil, err
		}
		outcomes[i].Path = filepath.ToSlash(path)
	}
	return outcomes, err
}

func generate(ctx context.Context, project clientproject.Project, directory string, check bool, outcomes *[]ArtifactOutcome) error {
	if !project.Found() {
		return failure.Wrap("generate project", failure.ProjectConfigMissing, errors.New("project configuration is required"))
	}
	// macOS /var is itself a symlink; generated output components must remain real.
	canonicalRoot, err := filepath.EvalSymlinks(project.Root)
	if err != nil {
		return err
	}
	project.Root = canonicalRoot
	project.Selection.Path = filepath.Join(canonicalRoot, filepath.Base(project.Selection.Path))
	if project.Declared == nil {
		return failure.Wrap("generate project", failure.ProjectConfigInvalid, errors.New("project declarations have not been loaded"))
	}
	declaration := *project.Declared
	if !filepath.IsAbs(directory) {
		directory = filepath.Join(project.Root, directory)
	}
	declarations, err := Declarations(declaration, project.Selection.Path, directory)
	if err != nil {
		return failure.Wrap("declare project types", failure.ProjectConfigInvalid, err)
	}
	// a portable client can name the project without a checkout at runtime.
	// only workloads require a Git origin. local connections need no project
	// identity; callers can supply it for remote connections when unbound.
	var source clientproject.SourceIdentity
	if len(declaration.Workloads) > 0 || declaration.Team != nil && project.Worktree.IsGit {
		source, err = project.SourceIdentity(ctx)
		if err != nil && len(declaration.Workloads) > 0 {
			return failure.Wrap("identify workload project", failure.ProjectConfigInvalid, err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	var projectName string
	if declaration.Team != nil && source.Key != "" {
		projectName = *declaration.Team + "/" + source.Key
	}
	files, err := pythonFacade(declaration, project.Selection.Path, projectName)
	if err != nil {
		return failure.Wrap("declare Python project types", failure.ProjectConfigInvalid, err)
	}
	files["project.d.ts"] = declarations
	protocols, err := declaration.ServiceProtocols()
	if err != nil {
		return err
	}
	files["services.ts"] = serviceFacts(protocols)
	files["environment.ts"] = environmentFacade(declaration, protocols, projectName)
	if len(declaration.Workloads) > 0 {
		files[workloadmanifest.Filename], err = workloadmanifest.Generate(declaration, source)
		if err != nil {
			return failure.Wrap("render workload metadata", failure.ProjectConfigInvalid, err)
		}
	}
	if err := writeArtifactOutcomes(directory, files, check, outcomes); err != nil {
		reason := failure.ProjectArtifactsWriteFailed
		if check {
			reason = failure.ProjectArtifactsInvalid
		}
		return failure.Wrap("generate project artifacts", reason, err)
	}
	return nil
}
