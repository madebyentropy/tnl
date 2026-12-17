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
	"net/url"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed stack.yaml
var source []byte

//go:embed pulumi.ts
var pulumi []byte

//go:embed main.tf
var terraform []byte

func Digest() string {
	sum := sha256.Sum256(source)
	return hex.EncodeToString(sum[:])
}

// a regional distribution contains <sha256>.yaml and <sha256>.zip objects.
// the publisher image is in ECR in the same region. no setup credential or
// AWS credentials belong in this catalog.
type Distribution struct {
	Bucket            string `json:"bucket"`
	Pairing           string `json:"pairing"`
	Launcher          string `json:"launcher,omitempty"`
	Guest             string `json:"guest,omitempty"`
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
	var catalog Catalog
	invalid := errors.New("invalid AWS integration catalog")
	if json.Unmarshal(data, &catalog, json.RejectUnknownMembers(true)) != nil || len(catalog) == 0 {
		return nil, invalid
	}
	digest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for region, d := range catalog {
		if !regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`).MatchString(region) ||
			!regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`).MatchString(d.Bucket) ||
			!digest.MatchString(d.Pairing) || d.Launcher == "" && d.Image == "" ||
			(d.Launcher != "" || d.Guest != "" || d.ControlRole != "") && (!digest.MatchString(d.Launcher) || !digest.MatchString(d.Guest)) ||
			d.ControlRole != "" && !regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$`).MatchString(d.ControlRole) ||
			(d.Image != "" || d.Repository != "" || d.RepositoryAccount != "") && (!digest.MatchString(d.Image) || !regexp.MustCompile(`^[a-z0-9][a-z0-9_./-]+$`).MatchString(d.Repository)) ||
			d.RepositoryAccount != "" && !regexp.MustCompile(`^[0-9]{12}$`).MatchString(d.RepositoryAccount) {
			return nil, invalid
		}
	}
	return catalog, nil
}

type Setup struct {
	Name, Team, Registration, ControlURL, Compute, Region string
	Distribution
}

func (s Setup) parameters() map[string]string {
	params := map[string]string{"Team": s.Team, "Integration": s.Name, "ControlUrl": s.ControlURL, "Registration": s.Registration, "Compute": s.Compute}
	if s.Bucket != "" {
		params["Artifacts"], params["PairingDigest"] = s.Bucket, s.Pairing
		if s.Compute == "microvm" {
			params["GuestDigest"], params["LauncherDigest"], params["ControlRole"] = s.Guest, s.Launcher, s.ControlRole
		} else if s.Image != "" {
			params["Repository"], params["RepositoryAccount"], params["ImageDigest"] = s.Repository, s.RepositoryAccount, s.Image
		}
	}
	return params
}

func (s Setup) ConsoleURL() string {
	if s.Bucket == "" || s.Compute == "ecs" && s.Image == "" || s.Compute == "microvm" && s.Guest == "" {
		return ""
	}
	template := "https://" + s.Bucket + ".s3." + s.Region + ".amazonaws.com/" + Digest() + ".yaml"
	q := url.Values{"templateURL": {template}, "stackName": {"tnl-" + s.Name}}
	for name, value := range s.parameters() {
		if value != "" {
			q.Set("param_"+name, value)
		}
	}
	return "https://" + s.Region + ".console.aws.amazon.com/cloudformation/home?region=" + s.Region + "#/stacks/quickcreate?" + q.Encode()
}

// prefill only parameter defaults. retain CloudFormation short-form tags,
// resources, IAM policies, rules and conditions from the reviewed source.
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
			return yaml.Marshal(&doc)
		}
	}
	return nil, errors.New("missing AWS template parameter")
}

func (s Setup) Download(kind string) (string, []byte, error) {
	template, err := s.template()
	if err != nil {
		return "", nil, err
	}
	name := "tnl-" + s.Name
	if kind == "cloudformation" {
		return name + ".yaml", template, nil
	}
	var wrapper []byte
	var path string
	switch kind {
	case "pulumi":
		path, wrapper = "integration.ts", pulumi
	case "terraform":
		path, wrapper = "main.tf", terraform
	default:
		return "", nil, errors.New("unknown installation format")
	}
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	for _, file := range []struct {
		name     string
		contents []byte
	}{{"stack.yaml", template}, {path, wrapper}} {
		entry, err := archive.Create(file.name)
		if err != nil {
			return "", nil, err
		}
		if _, err = entry.Write(file.contents); err != nil {
			return "", nil, err
		}
	}
	if err = archive.Close(); err != nil {
		return "", nil, err
	}
	return strings.Join([]string{name, kind}, "-") + ".zip", buf.Bytes(), nil
}
