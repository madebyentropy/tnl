// distribute one linux/arm64 build to the release repositories. only a
// complete, verified release can supply the catalog for tnl and tnld.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	awsstack "github.com/madebyentropy/tnl/deploy/aws"
	"github.com/madebyentropy/tnl/internal/naming"
	"golang.org/x/sync/errgroup"
)

func main() {
	dir := flag.String("dir", "dist/aws", "release:aws:build directory")
	account := flag.String("account", "", "AWS account owning the regional repositories")
	regions := flag.String("regions", "", "comma-separated deployment regions")
	role := flag.String("control-role", "", "hosted control task role ARN")
	commit := flag.String("commit", "", "release commit")
	publish := flag.Bool("publish", false, "publish to AWS and write hosted.json")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	if err := run(ctx, *dir, *account, *regions, *role, *commit, *publish); err != nil {
		log.Fatal(err)
	}
}

type release struct {
	image   image
	objects map[string][]byte
	catalog awsstack.Catalog
	commit  string
}

func run(ctx context.Context, dir, account, regions, role, commit string, publish bool) error {
	catalogPath := filepath.Join(dir, "hosted.json")
	if err := os.Remove(catalogPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !regexp.MustCompile(`^[a-f0-9]{40}$`).MatchString(commit) {
		return errors.New("expected the full release commit")
	}
	r := release{objects: make(map[string][]byte), commit: commit}
	img, err := loadImage(filepath.Join(dir, "image"))
	if err != nil {
		return err
	}
	r.image = img
	for _, name := range []string{"pairing", "launcher"} {
		body, err := lambdaArchive(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		r.objects[name] = body
		if err := os.WriteFile(filepath.Join(dir, name+".zip"), body, 0644); err != nil {
			return err
		}
	}
	if err := r.prepare(account, regions, role); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "console.yaml"), r.objects["console"], 0644); err != nil {
		return err
	}
	if !publish {
		log.Printf("prepared %d regions; no AWS requests", len(r.catalog))
		return writeCatalog(filepath.Join(dir, "preview.json"), r.catalog)
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return err
	}
	if aws.ToString(identity.Account) != account {
		return errors.New("AWS caller is not in the release account")
	}
	return r.distribute(ctx, catalogPath, func(ctx context.Context, region string, d awsstack.Distribution) error {
		regional := cfg.Copy()
		regional.Region = region
		return r.publish(ctx, regional, d)
	})
}

func hash(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// normalize timestamps and modes so rerunning a release produces the same
// archives regardless of checkout time or umask.
func lambdaArchive(binary string) ([]byte, error) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range []string{"bootstrap", "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt"} {
		path, mode := name, os.FileMode(0644)
		if name == "bootstrap" {
			path, mode = binary, 0755
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(mode)
		f, err := w.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (r *release) prepare(account, regions, role string) error {
	if account == "" || role == "" {
		return errors.New("set the release account and hosted control role")
	}
	r.catalog = make(awsstack.Catalog)
	d := awsstack.Distribution{
		Repository: "tnl-publisher", RepositoryAccount: account, ControlRole: role,
		Pairing: hash(r.objects["pairing"]), Launcher: hash(r.objects["launcher"]), Image: hash(r.image.manifest),
	}
	for _, region := range strings.Split(regions, ",") {
		region = strings.TrimSpace(region)
		if _, exists := r.catalog[region]; exists || region == "" {
			return errors.New("expected a nonempty list of distinct AWS regions")
		}
		d.Bucket = "tnl-integrations-" + account + "-" + region
		r.catalog[region] = d
	}
	if err := r.catalog.Validate(); err != nil {
		return err
	}
	template, err := r.catalog.ConsoleTemplate()
	if err != nil {
		return err
	}
	r.objects["console"] = template
	// check the inline CloudFormation limit with customer inputs too.
	_, err = (awsstack.Setup{
		Regions: r.catalog, Name: strings.Repeat("a", 32), Team: strings.Repeat("b", 63),
		Registration: "int_" + strings.Repeat("c", 22), ControlURL: naming.DefaultControlURL,
	}).Files("cloudformation")
	return err
}

func (r *release) distribute(ctx context.Context, path string, publish func(context.Context, string, awsstack.Distribution) error) error {
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(4)
	for region, d := range r.catalog {
		group.Go(func() error {
			if err := publish(ctx, region, d); err != nil {
				return fmt.Errorf("%s: %w", region, err)
			}
			log.Printf("verified %s", region)
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return err
	}
	return writeCatalog(path, r.catalog)
}

func writeCatalog(path string, catalog awsstack.Catalog) error {
	data, err := json.Marshal(catalog)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0644); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
