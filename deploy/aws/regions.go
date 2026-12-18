package awsstack

import (
	"embed"
	"errors"
	"io/fs"

	"github.com/madebyentropy/tnl/internal/naming"
	"go.yaml.in/yaml/v3"
)

// only published builds belong here. source builds without a hosted
// distribution still accept an operator catalog or explicit deployment pins.
//
//go:embed regions
var hosted embed.FS

func OfflineCatalog(origin, path string) (Catalog, error) {
	return catalogFor(hosted, origin, path)
}

func catalogFor(build fs.FS, origin, path string) (Catalog, error) {
	if path != "" {
		return Load(path)
	}
	if origin != naming.DefaultControlURL {
		return nil, nil
	}
	data, err := fs.ReadFile(build, "regions/hosted.json")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseCatalog(data)
}

// the release uploads this exact template before building tnl and tnld.
// only the customer's setup link contains a registration or team name.
func (c Catalog) ConsoleTemplate() ([]byte, error) {
	if len(c) == 0 {
		return nil, errors.New("missing regional builds")
	}
	return (Setup{ControlURL: naming.DefaultControlURL, Regions: c}).template()
}

// replace artifact parameters with lookups in the same deployment region.
// an unsupported region must fail rather than silently selecting another
// account, image, or activation principal.
func (c Catalog) bind(root *yaml.Node, origin string) error {
	builds := map[string]map[string]string{}
	shared := 0
	for region, d := range c {
		builds[region] = d.pins()
		if d.RepositoryAccount != "" {
			shared++
		}
	}
	// only a mixed operator catalog needs to choose the owner at deployment.
	fixedOwner := shared == 0 || shared == len(c)
	pins := Distribution{}.pins()
	var replace func(*yaml.Node)
	replace = func(node *yaml.Node) {
		if fixedOwner && node.Tag == "!If" && node.Content[0].Value == "SharedRepository" {
			branch := 1
			if shared == 0 {
				branch = 2
			}
			*node = *node.Content[branch]
		}
		if _, ok := pins[node.Value]; ok && node.Tag == "!Ref" {
			key := node.Value
			*node = yaml.Node{Kind: yaml.SequenceNode, Tag: "!FindInMap", Style: yaml.FlowStyle, Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Value: "RegionalBuilds"},
				{Kind: yaml.ScalarNode, Tag: "!Ref", Value: "AWS::Region"},
				{Kind: yaml.ScalarNode, Value: key},
			}}
			return
		}
		for _, child := range node.Content {
			replace(child)
		}
	}
	for i := 0; i < len(root.Content); i += 2 {
		section := root.Content[i+1]
		switch root.Content[i].Value {
		case "Parameters":
			keep := section.Content[:0]
			for j := 0; j < len(section.Content); j += 2 {
				key, spec := section.Content[j], section.Content[j+1]
				if _, mapped := pins[key.Value]; mapped {
					continue
				}
				if key.Value == "ControlUrl" {
					// a different control service must supply its own principal.
					spec.Content = append(spec.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "AllowedValues"},
						&yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: origin}}})
				}
				keep = append(keep, key, spec)
			}
			section.Content = keep
		case "Resources", "Conditions":
			if fixedOwner && root.Content[i].Value == "Conditions" {
				for j := 0; j < len(section.Content); j += 2 {
					if section.Content[j].Value == "SharedRepository" {
						section.Content = append(section.Content[:j], section.Content[j+2:]...)
						break
					}
				}
			}
			replace(section)
		}
	}
	mappings := new(yaml.Node)
	root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "Mappings"}, mappings)
	return mappings.Encode(map[string]any{"RegionalBuilds": builds})
}
