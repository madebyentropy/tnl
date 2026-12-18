// package awsdiscovery reads the implementer's AWS profile for authoring.
// the publisher resolves targets independently using its own runtime role.
package awsdiscovery

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/madebyentropy/tnl/internal/config"
)

type Account struct {
	ID, Region string
}

var (
	accountID  = regexp.MustCompile(`^[0-9]{12}$`)
	regionName = regexp.MustCompile(config.AWSRegionPattern)
	ErrRegion  = errors.New("select an AWS region with --aws-region or in the AWS profile")
	ErrAccount = errors.New("the selected profile does not match the AWS account")
	ErrProfile = errors.New("check the AWS profile and sign in to AWS")
)

// the AWS CLI can list profiles without reading any credentials into tnl.
// a typed name or the SDK's default chain also works without the CLI.
func Profiles(ctx context.Context) []string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "aws", "configure", "list-profiles").Output()
	if err != nil {
		return nil
	}
	var profiles []string
	for line := range strings.Lines(string(out)) {
		if name := strings.TrimSpace(line); name != "" {
			profiles = append(profiles, name)
		}
	}
	return profiles
}

func Select(ctx context.Context, profile string, expected Account) (Account, error) {
	if expected.ID != "" && !accountID.MatchString(expected.ID) {
		return Account{}, errors.New("supply a 12-digit AWS account number")
	}
	if expected.Region != "" && !validRegion(expected.Region) {
		return Account{}, ErrRegion
	}
	// an administrator can prepare a registration for someone else to deploy.
	// these settings are constraints on pairing, never proof of ownership.
	if profile == "" && expected.ID != "" && expected.Region != "" {
		return expected, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, account, err := verifiedProfile(ctx, profile, expected)
	return account, err
}

func verifiedProfile(ctx context.Context, profile string, expected Account) (aws.Config, Account, error) {
	var options []func(*awsconfig.LoadOptions) error
	if profile != "" {
		options = append(options, awsconfig.WithSharedConfigProfile(profile))
	}
	if expected.Region != "" {
		options = append(options, awsconfig.WithRegion(expected.Region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return aws.Config{}, Account{}, ErrProfile
	}
	if !validRegion(cfg.Region) || expected.Region != "" && expected.Region != cfg.Region {
		return aws.Config{}, Account{}, ErrRegion
	}
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil || identity == nil || !accountID.MatchString(aws.ToString(identity.Account)) {
		return aws.Config{}, Account{}, ErrProfile
	}
	id := aws.ToString(identity.Account)
	if expected.ID != "" && id != expected.ID {
		return aws.Config{}, Account{}, ErrAccount
	}
	return cfg, Account{ID: id, Region: cfg.Region}, nil
}

func validRegion(region string) bool { return len(region) <= 32 && regionName.MatchString(region) }
