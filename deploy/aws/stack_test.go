package awsstack

import (
	"archive/zip"
	"bytes"
	"encoding/json/v2"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/madebyentropy/tnl/internal/naming"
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

func TestHostedRegionalSetup(t *testing.T) {
	dist := Distribution{Bucket: "release-west", Pairing: strings.Repeat("a", 64), Launcher: strings.Repeat("b", 64),
		ControlRole: "arn:aws:iam::123456789012:role/control", Repository: "tnl-publisher", RepositoryAccount: "123456789012", Image: strings.Repeat("c", 64)}
	regions := Catalog{"us-west-2": dist}
	dist.Bucket = "release-east"
	regions["us-east-1"] = dist
	data, err := json.Marshal(regions)
	if err != nil {
		t.Fatal(err)
	}
	build := fstest.MapFS{"regions/hosted.json": {Data: data}}
	catalog, err := catalogFor(build, naming.DefaultControlURL, "")
	if err != nil || !maps.Equal(catalog, regions) {
		t.Fatal("release lost regional builds", err)
	}
	if other, err := catalogFor(build, "https://control.example.com", ""); err != nil || other != nil {
		t.Fatal("self-hosted control inherited the hosted principal", err)
	}
	override := filepath.Join(t.TempDir(), "operator.json")
	if err := os.WriteFile(override, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := catalogFor(build, naming.DefaultControlURL, override); err == nil {
		t.Fatal("fell back to hosted pins for an invalid explicit catalog")
	}
	if absent, err := catalogFor(fstest.MapFS{}, naming.DefaultControlURL, ""); err != nil || absent != nil {
		t.Fatal("source build needs an operator catalog", err)
	}
	template, err := regions.ConsoleTemplate()
	if err != nil {
		t.Fatal(err)
	}
	setup := Setup{Region: "us-west-2", Name: "office", Team: "acme", Registration: "int_0123456789abcdefghijkl", ControlURL: naming.DefaultControlURL, Regions: catalog}
	_, query, ok := strings.Cut(setup.ConsoleURL(), "#/stacks/quickcreate?")
	values, err := url.ParseQuery(query)
	if !ok || err != nil || values.Get("templateURL") != "https://release-west.s3.us-west-2.amazonaws.com/"+digest(template)+".yaml" ||
		values.Get("param_Registration") != setup.Registration || bytes.Contains(template, []byte(setup.Registration)) {
		t.Fatal("console link must select the shared template and carry the registration separately", err)
	}
	_, download, err := setup.Download("cloudformation")
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{template, download} {
		var doc struct {
			Parameters map[string]any                          `yaml:"Parameters"`
			Mappings   map[string]map[string]map[string]string `yaml:"Mappings"`
		}
		if err := yaml.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		for region, d := range regions {
			if !maps.Equal(doc.Mappings["RegionalBuilds"][region], d.pins()) {
				t.Errorf("wrong builds for %s", region)
			}
		}
		for pin := range dist.pins() {
			if _, editable := doc.Parameters[pin]; editable || values.Has("param_"+pin) {
				t.Errorf("exposed %s as an input", pin)
			}
		}
	}
	setup.Region = "eu-central-1"
	if setup.ConsoleURL() != "" {
		t.Fatal("selected a different region's artifacts")
	}
}
