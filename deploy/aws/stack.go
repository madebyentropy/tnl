// package awsstack owns the customer AWS installation template and its
// distribution. console links and downloads select the same template bytes.
package awsstack

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/url"
	"os"
	"regexp"

	"go.yaml.in/yaml/v3"
)

//go:embed stack.yaml
var source []byte

//go:embed pulumi.ts
var pulumi []byte

//go:embed main.tf
var terraform []byte

func Digest() string {
	return digest(source)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// a regional distribution contains <sha256>.yaml and <sha256>.zip objects.
// the publisher image is in ECR in the same region. no setup credential or
// AWS credentials belong in this catalog.
type Distribution struct {
	Bucket            string `json:"bucket"`
	Pairing           string `json:"pairing"`
	Launcher          string `json:"launcher"`
	ControlRole       string `json:"control_role,omitempty"`
	Repository        string `json:"repository,omitempty"`
	RepositoryAccount string `json:"repository_account,omitempty"`
	Image             string `json:"image,omitempty"`
}

type Catalog map[string]Distribution

func Load(path string) (Catalog, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseCatalog(data)
}

func parseCatalog(data []byte) (Catalog, error) {
	var catalog Catalog
	if json.Unmarshal(data, &catalog, json.RejectUnknownMembers(true)) != nil {
		return nil, errors.New("invalid AWS integration catalog")
	}
	if err := catalog.Validate(); err != nil {
		return nil, err
	}
	return catalog, nil
}

func (catalog Catalog) Validate() error {
	invalid := errors.New("invalid AWS integration catalog")
	if len(catalog) == 0 {
		return invalid
	}
	digest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for region, d := range catalog {
		if !regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`).MatchString(region) ||
			!regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`).MatchString(d.Bucket) ||
			!digest.MatchString(d.Pairing) ||
			!digest.MatchString(d.Launcher) ||
			d.ControlRole != "" && !regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$`).MatchString(d.ControlRole) ||
			!digest.MatchString(d.Image) || !regexp.MustCompile(`^[a-z0-9][a-z0-9_./-]+$`).MatchString(d.Repository) ||
			d.RepositoryAccount != "" && !regexp.MustCompile(`^[0-9]{12}$`).MatchString(d.RepositoryAccount) {
			return invalid
		}
	}
	return nil
}

type Setup struct {
	Name, Team, Registration, ControlURL, Region string
	Distribution
	Regions Catalog
}

func (d Distribution) pins() map[string]string {
	return map[string]string{
		"Artifacts": d.Bucket, "PairingDigest": d.Pairing, "LauncherDigest": d.Launcher,
		"ControlRole": d.ControlRole, "Repository": d.Repository, "RepositoryAccount": d.RepositoryAccount, "ImageDigest": d.Image,
	}
}

func (s Setup) parameters() map[string]string {
	params := map[string]string{"ControlUrl": s.ControlURL}
	if s.Name != "" {
		params["Integration"] = s.Name
	}
	if s.Team != "" {
		params["Team"] = s.Team
	}
	if s.Registration != "" {
		params["Registration"] = s.Registration
	}
	if s.Bucket != "" {
		maps.Copy(params, s.Distribution.pins())
	}
	return params
}

func (s Setup) ConsoleURL() string {
	dist, hash := s.Distribution, Digest()
	if len(s.Regions) != 0 {
		var ok bool
		dist, ok = s.Regions[s.Region]
		if !ok || s.Bucket != "" {
			return ""
		}
		template, err := s.Regions.ConsoleTemplate()
		if err != nil {
			return ""
		}
		hash = digest(template)
	}
	if dist.Bucket == "" || dist.Image == "" {
		return ""
	}
	template := "https://" + dist.Bucket + ".s3." + s.Region + ".amazonaws.com/" + hash + ".yaml"
	q := url.Values{"templateURL": {template}, "stackName": {"tnl-" + s.Name}}
	for name, value := range s.parameters() {
		if value != "" {
			q.Set("param_"+name, value)
		}
	}
	return "https://" + s.Region + ".console.aws.amazon.com/cloudformation/home?region=" + s.Region + "#/stacks/quickcreate?" + q.Encode()
}

// keep the short-form tags and resource definitions from the reviewed source.
func (s Setup) template() ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(source, &doc); err != nil {
		return nil, err
	}
	root := doc.Content[0].Content
	for i := 0; i < len(root); i += 2 {
		if root[i].Value != "Parameters" {
			continue
		}
		nodes := root[i+1].Content
		params := s.parameters()
		for j := 0; j < len(nodes); j += 2 {
			value, ok := params[nodes[j].Value]
			if !ok {
				continue
			}
			delete(params, nodes[j].Value)
			spec := nodes[j+1]
			key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "Default"}
			def := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value, Style: yaml.DoubleQuotedStyle}
			found := false
			for k := 0; k < len(spec.Content); k += 2 {
				if spec.Content[k].Value == "Default" {
					spec.Content[k+1] = def
					found = true
					break
				}
			}
			if !found {
				spec.Content = append(spec.Content, key, def)
			}
		}
		if len(params) == 0 {
			if len(s.Regions) != 0 {
				if s.Bucket != "" {
					return nil, errors.New("choose either a regional catalog or a single distribution")
				}
				if err := s.Regions.bind(doc.Content[0], s.ControlURL); err != nil {
					return nil, err
				}
			}
			var body bytes.Buffer
			encoder := yaml.NewEncoder(&body)
			encoder.SetIndent(2)
			if err := encoder.Encode(&doc); err != nil {
				return nil, err
			}
			if err := encoder.Close(); err != nil {
				return nil, err
			}
			if body.Len() > 51200 {
				return nil, errors.New("AWS template exceeds 51200 bytes; supply a smaller regional catalog")
			}
			return body.Bytes(), nil
		}
	}
	return nil, errors.New("missing AWS template parameter")
}

type File struct {
	Name string
	Data []byte
}

// Files supplies the same sources to the CLI and the authenticated download.
// without a regional distribution the artifact pins remain deployment inputs.
func (s Setup) Files(kind string) ([]File, error) {
	template, err := s.template()
	if err != nil {
		return nil, err
	}
	files := []File{{"stack.yaml", template}}
	switch kind {
	case "cloudformation":
		files[0].Name = "tnl-" + s.Name + ".yaml"
	case "pulumi":
		files = append(files, File{"integration.ts", pulumi})
	case "terraform":
		files = append(files, File{"main.tf", terraform})
	default:
		return nil, errors.New("unknown installation format")
	}
	return files, nil
}

func (s Setup) Download(kind string) (string, []byte, error) {
	files, err := s.Files(kind)
	if err != nil {
		return "", nil, err
	}
	if len(files) == 1 {
		return files[0].Name, files[0].Data, nil
	}
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	for _, file := range files {
		entry, err := archive.Create(file.Name)
		if err != nil {
			return "", nil, err
		}
		if _, err = entry.Write(file.Data); err != nil {
			return "", nil, err
		}
	}
	if err = archive.Close(); err != nil {
		return "", nil, err
	}
	return "tnl-" + s.Name + "-" + kind + ".zip", buf.Bytes(), nil
}
