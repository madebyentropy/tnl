package config

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
)

// TargetTLS preserves omitted, explicitly plaintext, and verified TLS selections.
// true and {} normalize to the same verified TLS value; nil remains omission.
type TargetTLS struct {
	Disabled       bool    `json:"-" yaml:"-"`
	Hostname       *string `json:"hostname,omitempty" yaml:"hostname,omitempty" jsonschema_description:"Verified target certificate hostname or IP; defaults to the resolved target host. Independent of visitor TLS."`
	CA             *string `json:"ca,omitempty" yaml:"ca,omitempty" jsonschema_description:"system (the default), aws-rds, or CA-only PEM certificates. Never a path or URL. aws-rds selects pinned regional roots offline and verifies the exact database hostname."`
	AllowClassical bool    `json:"allow_classical,omitempty" yaml:"allow_classical,omitempty" jsonschema_description:"Allow classical key agreement while preferring hybrid. Still requires verified TLS 1.3; never permits plaintext."`
}

func (t *TargetTLS) Enabled() bool { return t != nil && !t.Disabled }

func (t *TargetTLS) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("true")) || bytes.Equal(data, []byte("false")) {
		enabled := bytes.Equal(data, []byte("true"))
		*t = TargetTLS{Disabled: !enabled}
		return nil
	}
	type object TargetTLS
	var value object
	if len(data) == 0 || data[0] != '{' {
		return errors.New("tls must be a boolean or an object")
	}
	if err := json.Unmarshal(data, &value, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	*t = TargetTLS(value)
	return nil
}

func (t TargetTLS) MarshalJSON() ([]byte, error) {
	if t.Disabled {
		if t.Hostname != nil || t.CA != nil || t.AllowClassical {
			return nil, errors.New("tls: false cannot select certificate trust or classical TLS")
		}
		return []byte("false"), nil
	}
	type object TargetTLS
	return json.Marshal(object(t))
}
