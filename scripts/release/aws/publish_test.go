package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	awsstack "github.com/madebyentropy/tnl/deploy/aws"
)

func TestCompleteCatalog(t *testing.T) {
	r := release{
		objects: map[string][]byte{"pairing": []byte("pair"), "launcher": []byte("launch")},
		image:   image{manifest: []byte("manifest")},
	}
	prepare := func(regions string) error {
		return r.prepare("123456789012", regions, "arn:aws:iam::234567890123:role/control")
	}
	for _, bad := range []string{"", "us-east-1,", "us-east-1, us-east-1", "unknown"} {
		if err := prepare(bad); err == nil {
			t.Fatalf("accepted regions %q", bad)
		}
	}
	if err := prepare("us-east-1, us-west-2"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hosted.json")
	missing := errors.New("missing repository")
	err := r.distribute(t.Context(), path, func(_ context.Context, region string, _ awsstack.Distribution) error {
		if region == "us-west-2" {
			return missing
		}
		return nil
	})
	if !errors.Is(err, missing) {
		t.Fatal("lost publication failure", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("emitted an incomplete catalog", err)
	}
	err = r.distribute(t.Context(), path, func(_ context.Context, region string, d awsstack.Distribution) error {
		if d.Bucket != "tnl-integrations-123456789012-"+region || d.Pairing != hash([]byte("pair")) ||
			d.Launcher != hash([]byte("launch")) || d.Image != hash(r.image.manifest) {
			return errors.New("wrong regional artifacts")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := awsstack.Load(path)
	if err != nil || len(got) != 2 || !maps.Equal(got, r.catalog) {
		t.Fatal("invalid release catalog", err)
	}
	template, err := got.ConsoleTemplate()
	if err != nil || !bytes.Equal(template, r.objects["console"]) {
		t.Fatal("released control would link to a different template", err)
	}
}

// exercise SDK signing, regional endpoints and error decoding without AWS.
type transport func(http.ResponseWriter, *http.Request)

func (f transport) Do(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	f(w, req)
	return w.Result(), nil
}

func regional(f transport) aws.Config {
	return aws.Config{
		Region: "us-west-2", HTTPClient: f, RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
	}
}

func TestImmutablePublicObjects(t *testing.T) {
	d := awsstack.Distribution{Bucket: "release-bucket", RepositoryAccount: "123456789012"}
	data := []byte("release")
	sum := sha256.Sum256(data)
	key := hash(data) + ".zip"
	var existing []byte
	gets := 0
	client := s3.NewFromConfig(regional(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Host != "release-bucket.s3.us-west-2.amazonaws.com" || req.URL.Path != "/"+key {
			t.Fatal("unexpected artifact address", req.URL)
		}
		switch req.Method {
		case "PUT":
			if req.Header.Get("Authorization") == "" || req.Header.Get("If-None-Match") != "*" ||
				req.Header.Get("X-Amz-Expected-Bucket-Owner") != d.RepositoryAccount ||
				req.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
				t.Fatal("missing publisher, write precondition, owner or checksum")
			}
			if existing != nil {
				w.WriteHeader(http.StatusPreconditionFailed)
				fmt.Fprint(w, "<Error><Code>PreconditionFailed</Code></Error>")
				return
			}
			var err error
			existing, err = io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
		case "GET":
			gets++
			if req.Header.Get("Authorization") != "" {
				t.Fatal("checked object readability with release credentials")
			}
			w.Write(existing)
		default:
			t.Fatal("unexpected S3 operation", req.Method)
		}
	}))
	for range 2 {
		if err := put(t.Context(), client, d, key, data); err != nil {
			t.Fatal(err)
		}
	}
	existing = append(existing, '!')
	if err := put(t.Context(), client, d, key, data); err == nil || gets != 3 {
		t.Fatal("accepted conflicting bytes or skipped readback on retry", err)
	}
}

func TestImmutablePublisher(t *testing.T) {
	layer := []byte("publisher")
	digest := "sha256:" + hash(layer)
	img := image{manifest: []byte(`{"schemaVersion":2}`), blobs: map[string][]byte{digest: layer}}
	tag := strings.Repeat("a", 40)
	policy := `{"Statement":[
		{"Effect":"Allow","Principal":"*","Action":["ecr:BatchGetImage","ecr:GetDownloadUrlForLayer","ecr:BatchCheckLayerAvailability"]},
		{"Effect":"Deny","Principal":"*","Action":"ecr:BatchDeleteImage"}
	]}`
	var uploaded []byte
	var manifest string
	client := ecr.NewFromConfig(regional(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Host != "api.ecr.us-west-2.amazonaws.com" || req.Header.Get("Authorization") == "" {
			t.Fatal("unexpected ECR endpoint or missing credentials", req.URL)
		}
		var in struct {
			RepositoryName, ImageTag, ImageDigest, ImageManifest string
			RepositoryNames                                      []string
			PartFirstByte, PartLastByte                          int
			LayerPartBlob                                        []byte
			LayerDigests                                         []string
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil ||
			in.RepositoryName != "tnl-publisher" && (len(in.RepositoryNames) != 1 || in.RepositoryNames[0] != "tnl-publisher") {
			t.Fatal("invalid publisher request", err)
		}
		switch op := strings.TrimPrefix(req.Header.Get("X-Amz-Target"), "AmazonEC2ContainerRegistry_V20150921."); op {
		case "DescribeRepositories":
			fmt.Fprint(w, `{"repositories":[{"imageTagMutability":"IMMUTABLE"}]}`)
		case "GetRepositoryPolicy":
			fmt.Fprintf(w, `{"policyText":%q}`, policy)
		case "BatchCheckLayerAvailability":
			if manifest == "" {
				fmt.Fprint(w, `{}`)
			} else {
				fmt.Fprintf(w, `{"layers":[{"layerDigest":%q,"layerAvailability":"AVAILABLE"}]}`, digest)
			}
		case "InitiateLayerUpload":
			fmt.Fprint(w, `{"uploadId":"first","partSize":4}`)
		case "UploadLayerPart":
			if in.PartFirstByte != len(uploaded) || in.PartLastByte != len(uploaded)+len(in.LayerPartBlob)-1 {
				t.Fatal("invalid part range")
			}
			uploaded = append(uploaded, in.LayerPartBlob...)
			fmt.Fprint(w, `{}`)
		case "CompleteLayerUpload":
			if len(in.LayerDigests) != 1 || in.LayerDigests[0] != "sha256:"+hash(uploaded) {
				t.Fatal("uploaded layer does not match the manifest")
			}
			fmt.Fprint(w, `{}`)
		case "PutImage":
			if in.ImageTag != tag || in.ImageDigest != "sha256:"+hash(img.manifest) || !bytes.Equal(uploaded, layer) {
				t.Fatal("published wrong build")
			}
			if manifest != "" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"__type":"ImageTagAlreadyExistsException"}`)
				return
			}
			manifest = in.ImageManifest
			fmt.Fprint(w, `{}`)
		case "BatchGetImage":
			fmt.Fprintf(w, `{"images":[{"imageId":{"imageTag":%q,"imageDigest":"sha256:%s"},"imageManifest":%q}]}`, tag, hash([]byte(manifest)), manifest)
		default:
			t.Fatal("unexpected ECR operation", op)
		}
	}))
	for range 2 {
		if err := img.push(t.Context(), client, "tnl-publisher", tag); err != nil {
			t.Fatal(err)
		}
	}
	manifest = `{"unexpected":true}`
	if err := img.push(t.Context(), client, "tnl-publisher", tag); err == nil {
		t.Fatal("reused an immutable tag with a different manifest")
	}
	manifest = string(img.manifest)
	policy = strings.Replace(policy, "ecr:GetDownloadUrlForLayer", "ecr:PutImage", 1)
	if err := img.push(t.Context(), client, "tnl-publisher", tag); err == nil {
		t.Fatal("accepted repository without customer layer downloads")
	}
}
