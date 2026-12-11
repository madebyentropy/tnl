package config

import (
	json "encoding/json/v2"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestDurationCodecsKeepStringValues(t *testing.T) {
	for _, text := range []string{"1ns", "1µs", "2.5s", "1h", "168h"} {
		t.Run(text, func(t *testing.T) {
			var value Duration
			if err := json.Unmarshal([]byte(`"`+text+`"`), &value); err != nil {
				t.Fatal(err)
			}
			wire, err := yaml.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			var node yaml.Node
			if err := yaml.Unmarshal(wire, &node); err != nil || len(node.Content) != 1 || node.Content[0].Tag != "!!str" {
				t.Fatal("duration was not serialized as a YAML string", string(wire), err)
			}
			var restored Duration
			if err := yaml.Unmarshal(wire, &restored); err != nil || restored != value {
				t.Fatal("YAML roundtrip changed duration", string(wire), err)
			}
			wire, err = json.Marshal(restored)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(wire, &restored); err != nil || restored != value {
				t.Fatal("JSON roundtrip changed duration", string(wire), err)
			}
		})
	}
}
