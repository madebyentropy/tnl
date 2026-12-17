package awsstack

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"

	"github.com/madebyentropy/tnl/internal/naming"
	"go.yaml.in/yaml/v3"
)

// only published builds belong here. source builds without a hosted
// distribution still accept an operator catalog or explicit deployment pins.
//
//go:embed regions.json
var hosted []byte

func OfflineCatalog(origin, path string) (Catalog, error) {
	if path != "" {
		return Load(path)
	}
	if origin != naming.DefaultControlURL || bytes.Equal(bytes.TrimSpace(hosted), []byte("{}")) {
		return nil, nil
	}
	return parseCatalog(hosted)
}

// replace artifact parameters with lookups in the same deployment region.
// an unsupported region must fail rather than silently selecting another
// account, image, or activation principal.
func (c Catalog) bind(root *yaml.Node, origin string) error {
	builds := map[string]map[string]string{}
	for region, d := range c {
		if d.Launcher == "" {
			return fmt.Errorf("AWS catalog: supply the launcher digest for %s to support activation from zero", region)
		}
		builds[region] = d.pins()
	}
	pins := Distribution{}.pins()
	var replace func(*yaml.Node)
	replace = func(node *yaml.Node) {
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
		case "Rules":
			// all regions above carry activation code. retain other rules
			// if added to the shared template.
			if len(section.Content) != 2 || section.Content[0].Value != "ActivationCode" {
				return errors.New("unexpected AWS template rules")
			}
			root.Content[i].Value = "Mappings"
			if err := section.Encode(map[string]any{"RegionalBuilds": builds}); err != nil {
				return err
			}
		case "Resources", "Conditions":
			replace(section)
		}
	}
	return nil
}
