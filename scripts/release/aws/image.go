package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecr/types"
)

// buildx exports a single-platform OCI layout. push the same manifest bytes
// in every region without a docker login or a docker daemon during publication.
type image struct {
	manifest []byte
	blobs    map[string][]byte
}

type descriptor struct {
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}

func loadImage(dir string) (image, error) {
	var img image
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return img, err
	}
	var index struct{ Manifests []descriptor }
	if json.Unmarshal(data, &index) != nil || len(index.Manifests) != 1 {
		return img, errors.New("expected one OCI publisher manifest")
	}
	read := func(d descriptor) ([]byte, error) {
		if !regexp.MustCompile(`^sha256:[a-f0-9]{64}$`).MatchString(d.Digest) {
			return nil, errors.New("invalid OCI digest")
		}
		body, err := os.ReadFile(filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(d.Digest, "sha256:")))
		if err != nil {
			return nil, err
		}
		if len(body) != d.Size || "sha256:"+hash(body) != d.Digest {
			return nil, fmt.Errorf("invalid OCI blob %s", d.Digest)
		}
		return body, nil
	}
	img.manifest, err = read(index.Manifests[0])
	if err != nil {
		return img, err
	}
	var manifest struct {
		Config descriptor
		Layers []descriptor
	}
	if json.Unmarshal(img.manifest, &manifest) != nil || len(manifest.Layers) == 0 {
		return img, errors.New("expected an OCI publisher image")
	}
	img.blobs = make(map[string][]byte)
	for _, d := range append(manifest.Layers, manifest.Config) {
		body, err := read(d)
		if err != nil {
			return img, err
		}
		img.blobs[d.Digest] = body
	}
	var config struct {
		OS, Architecture string
		Config           struct{ Entrypoint []string }
	}
	if json.Unmarshal(img.blobs[manifest.Config.Digest], &config) != nil || config.OS != "linux" || config.Architecture != "arm64" ||
		len(config.Config.Entrypoint) != 1 || config.Config.Entrypoint[0] != "/publisher" {
		return img, errors.New("expected the linux/arm64 /publisher entrypoint")
	}
	return img, nil
}

func (img image) push(ctx context.Context, client *ecr.Client, repo, tag string) error {
	res, err := client.DescribeRepositories(ctx, &ecr.DescribeRepositoriesInput{RepositoryNames: []string{repo}})
	if err != nil {
		return err
	}
	if len(res.Repositories) != 1 || res.Repositories[0].ImageTagMutability != types.ImageTagMutabilityImmutable {
		return errors.New("publisher repository must enforce immutable tags")
	}
	policy, err := client.GetRepositoryPolicy(ctx, &ecr.GetRepositoryPolicyInput{RepositoryName: &repo})
	if err != nil {
		return err
	}
	if !releasePolicy(aws.ToString(policy.PolicyText)) {
		return errors.New("publisher repository must allow customer pulls and retain published images; check the integration-region stack")
	}
	digests := make([]string, 0, len(img.blobs))
	for digest := range img.blobs {
		digests = append(digests, digest)
	}
	have, err := client.BatchCheckLayerAvailability(ctx, &ecr.BatchCheckLayerAvailabilityInput{
		RepositoryName: &repo, LayerDigests: digests,
	})
	if err != nil {
		return err
	}
	if len(have.Failures) > 0 {
		return fmt.Errorf("check publisher layers: %s", have.Failures[0].FailureCode)
	}
	available := make(map[string]bool)
	for _, layer := range have.Layers {
		available[aws.ToString(layer.LayerDigest)] = layer.LayerAvailability == types.LayerAvailabilityAvailable
	}
	for digest, data := range img.blobs {
		if !available[digest] {
			if err := upload(ctx, client, repo, digest, data); err != nil {
				return err
			}
		}
	}
	digest := "sha256:" + hash(img.manifest)
	_, err = client.PutImage(ctx, &ecr.PutImageInput{
		RepositoryName: &repo, ImageTag: &tag, ImageDigest: &digest, ImageManifest: aws.String(string(img.manifest)),
	})
	var existing *types.ImageAlreadyExistsException
	var tagged *types.ImageTagAlreadyExistsException
	if err != nil && !errors.As(err, &existing) && !errors.As(err, &tagged) {
		return err
	}
	got, err := client.BatchGetImage(ctx, &ecr.BatchGetImageInput{
		RepositoryName: &repo, ImageIds: []types.ImageIdentifier{{ImageTag: &tag}},
		AcceptedMediaTypes: []string{"application/vnd.oci.image.manifest.v1+json"},
	})
	if err != nil {
		return err
	}
	if len(got.Images) != 1 || got.Images[0].ImageId == nil || aws.ToString(got.Images[0].ImageId.ImageTag) != tag ||
		aws.ToString(got.Images[0].ImageId.ImageDigest) != digest ||
		aws.ToString(got.Images[0].ImageManifest) != string(img.manifest) {
		return fmt.Errorf("ECR tag %s does not match %s", tag, digest)
	}
	return nil
}

// the publishing role can read its own uploads even if the cross-account
// grant is missing. check the two statements from the regional bootstrap.
func releasePolicy(text string) bool {
	var policy struct {
		Statement []struct {
			Effect, Principal string
			Action, Condition json.RawMessage
		}
	}
	if json.Unmarshal([]byte(text), &policy) != nil || len(policy.Statement) != 2 {
		return false
	}
	var pull, retain bool
	for _, statement := range policy.Statement {
		if statement.Principal != "*" || statement.Condition != nil {
			return false
		}
		var actions []string
		if err := json.Unmarshal(statement.Action, &actions); err != nil {
			var one string
			if json.Unmarshal(statement.Action, &one) != nil {
				return false
			}
			actions = []string{one}
		}
		slices.Sort(actions)
		switch statement.Effect {
		case "Allow":
			pull = slices.Equal(actions, []string{"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"})
		case "Deny":
			retain = slices.Equal(actions, []string{"ecr:BatchDeleteImage"})
		}
	}
	return pull && retain
}

func upload(ctx context.Context, client *ecr.Client, repo, digest string, data []byte) error {
	start, err := client.InitiateLayerUpload(ctx, &ecr.InitiateLayerUploadInput{RepositoryName: &repo})
	if err != nil {
		return err
	}
	size := aws.ToInt64(start.PartSize)
	if size <= 0 || size > 20<<20 {
		return fmt.Errorf("unexpected ECR part size %d", size)
	}
	for first := int64(0); first < int64(len(data)); first += size {
		end := min(first+size, int64(len(data)))
		_, err := client.UploadLayerPart(ctx, &ecr.UploadLayerPartInput{
			RepositoryName: &repo, UploadId: start.UploadId, LayerPartBlob: data[first:end],
			PartFirstByte: &first, PartLastByte: aws.Int64(end - 1),
		})
		if err != nil {
			return err
		}
	}
	_, err = client.CompleteLayerUpload(ctx, &ecr.CompleteLayerUploadInput{
		RepositoryName: &repo, UploadId: start.UploadId, LayerDigests: []string{digest},
	})
	var existing *types.LayerAlreadyExistsException
	if errors.As(err, &existing) {
		return nil
	}
	return err
}
