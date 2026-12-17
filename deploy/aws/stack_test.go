package awsstack

import (
	"archive/zip"
	"bytes"
	"encoding/json/v2"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestRegionalCost(t *testing.T) {
	for _, tc := range []struct {
		region           string
		tasks            int
		compute, address float64
	}{
		{"us-west-2", 0, 0, 0},
		{"us-west-2", 1, 7.21, 3.65},
		{"us-west-2", 8, 57.67, 29.20},
		{"ap-south-1", 1, 5.30, 3.65},
	} {
		if compute, ip, ok := MonthlyCost(tc.region, tc.tasks); !ok || compute != tc.compute || ip != tc.address {
			t.Fatalf("%s at %d: compute %.2f, address %.2f", tc.region, tc.tasks, compute, ip)
		}
	}
	if _, _, ok := MonthlyCost("us-unknown-1", 1); ok {
		t.Fatal("estimated another region's price")
	}
}

func TestRegionalSetup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "integrations.json")
	const region = "us-west-2"
	dist := Distribution{Bucket: "tnl-west", Pairing: strings.Repeat("1", 64), Launcher: strings.Repeat("3", 64),
		ControlRole: "arn:aws:iam::123456789012:role/control", Repository: "tnl/publisher", RepositoryAccount: "123456789012", Image: strings.Repeat("4", 64)}
	data, err := json.Marshal(Catalog{region: dist})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	catalog, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("console and downloads", func(t *testing.T) {
		s := Setup{Region: region, Name: "office", Team: "acme", Registration: "int_0123456789abcdefghijkl", ControlURL: "https://control.example:8443", Distribution: catalog[region]}
		_, q, ok := strings.Cut(s.ConsoleURL(), "#/stacks/quickcreate?")
		values, err := url.ParseQuery(q)
		if !ok || err != nil || values.Get("param_ControlUrl") != s.ControlURL || values.Get("param_Registration") != s.Registration || values.Has("param_Compute") || values.Get("templateURL") != "https://tnl-west.s3.us-west-2.amazonaws.com/"+Digest()+".yaml" {
			t.Fatal("invalid console link", err)
		}
		if values.Get("param_ImageDigest") != dist.Image || values.Get("param_LauncherDigest") != dist.Launcher {
			t.Fatal("wrong runtime artifacts")
		}
		_, body, err := s.Download("cloudformation")
		if err != nil {
			t.Fatal(err)
		}
		var stack struct {
			Parameters map[string]struct {
				Default string `yaml:"Default"`
			} `yaml:"Parameters"`
		}
		if err := yaml.Unmarshal(body, &stack); err != nil {
			t.Fatal(err)
		}
		for key, value := range values {
			if field, ok := strings.CutPrefix(key, "param_"); ok && stack.Parameters[field].Default != value[0] {
				t.Errorf("console and download disagree on %s", field)
			}
		}
		for kind, filename := range map[string]string{"terraform": "main.tf", "pulumi": "integration.ts"} {
			_, data, err := s.Download(kind)
			if err != nil {
				t.Fatal(err)
			}
			z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil || len(z.File) != 2 || z.File[1].Name != filename {
				t.Fatal("invalid IaC archive", err)
			}
			file, err := z.Open("stack.yaml")
			if err != nil {
				t.Fatal(err)
			}
			embedded, err := io.ReadAll(file)
			file.Close()
			if err != nil || !bytes.Equal(embedded, body) {
				t.Fatal("IaC wrapper does not use the same template")
			}
		}
	})
	for _, invalid := range []string{`{}`, `{"us-west-2":{"bucket":"example"}}`, strings.Replace(string(data), "tnl-west", "a.example/other", 1), strings.Replace(string(data), dist.Launcher, "latest", 1), strings.Replace(string(data), `"bucket"`, `"unknown"`, 1)} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("accepted invalid catalog")
		}
	}
}
