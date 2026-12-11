package main

import (
	"context"
	"errors"
	"io"
	"path/filepath"

	"github.com/madebyentropy/tnl/internal/clioutput"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/identity/credentialfile"
)

func runPublisherUpgradeKey(ctx context.Context, f publisherUpgradeKeyCommand, output, diagnostics io.Writer) (result error) {
	if !opaqueid.Valid(f.ID, opaqueid.PublisherIdentityPrefix) {
		return publisherCLIError("pass a saved publisher identity ID")
	}
	if (f.CredentialFile == "") != (f.OutputFile == "") {
		return publisherCLIError("--credential-file and --output-file are required together")
	}
	if f.JobID != "" && (f.CredentialFile != "" || !validJobID(f.JobID)) ||
		f.JobID == "" && (f.System || f.SystemStateDir != "") {
		return publisherCLIError("select a stopped --job or a --credential-file, not both; --system requires --job")
	}
	if f.SDKInstance != "" && (f.JobID != "" || f.CredentialFile != "") {
		return publisherCLIError("select --sdk-instance, --job, or --credential-file")
	}
	var source credentialfile.KeyUpgradeSource
	if f.CredentialFile != "" {
		input, inputErr := filepath.Abs(f.CredentialFile)
		output, outputErr := filepath.Abs(f.OutputFile)
		if inputErr != nil || outputErr != nil || input == output {
			return publisherCLIError("choose a new --output-file; the old credential is not overwritten")
		}
		var err error
		source, err = credentialfile.ReadKeyUpgradeSource(input)
		if err != nil {
			return err
		}
		if source.Identity.ID != f.ID {
			return publisherCLIError("credential file belongs to a different publisher identity")
		}
	}
	session, err := openTeamSession(ctx, f.selection(), "tnl publisher upgrade-key", diagnostics)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, session.Close()) }()
	current, err := session.Current(ctx)
	if err != nil {
		return err
	}
	if f.SDKInstance != "" {
		files, err := session.Database().PublisherEnrollmentFiles(f.SDKInstance)
		if err != nil {
			return err
		}
		if err := publisheridentity.UpgradeEnrollmentSigningKey(ctx, session.Store(), session.Authenticated().Control, files,
			session.Authenticated().ServerEndpoint, current.Team().Id, f.ID); err != nil {
			return err
		}
	} else if f.JobID != "" {
		registry, err := (jobStatusOptions{System: f.System, SystemStateDir: f.SystemStateDir}).openInstalled(ctx)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, registry.Close()) }()
		if _, err := registry.UpgradePublisherSigningKey(ctx, f.JobID, f.ID, session.Authenticated().ServerEndpoint, current.Team().Id, session.Authenticated().Control); err != nil {
			return err
		}
	} else if f.CredentialFile != "" {
		if source.Server != session.Authenticated().ServerEndpoint {
			return publisherCLIError("credential file belongs to a different control URL; select its --server")
		}
		replacement, err := publisheridentity.UpgradeSigningKey(ctx, session.Store(), session.Authenticated().Control, current.Team().Id, f.ID, &source.Identity)
		defer clear(replacement.SigningKey)
		if err != nil {
			return err
		}
		if err := source.ExportReplacement(f.OutputFile, replacement); err != nil {
			return err
		}
	} else {
		if _, err := publisheridentity.UpgradeSavedSigningKey(ctx, session.Store(), session.Authenticated().Control, current.Team().Id, f.ID); err != nil {
			return err
		}
	}
	return writeResult(output, clioutput.Line("Upgraded publisher "+f.ID+" to ML-DSA-65."))
}
