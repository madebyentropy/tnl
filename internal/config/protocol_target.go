package config

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"strings"
)

// a scalar selects an existing listener. object selectors are mutually
// exclusive and carry any protocol-specific settings beside the selector.
type ProtocolTarget struct {
	Address      *Target    `json:"address,omitempty" yaml:"address,omitempty"`
	App          *bool      `json:"app,omitempty" yaml:"app,omitempty"`
	Compose      *string    `json:"compose,omitempty" yaml:"compose,omitempty"`
	Project      *string    `json:"project,omitempty" yaml:"project,omitempty"`
	File         *string    `json:"file,omitempty" yaml:"file,omitempty"`
	Docker       *string    `json:"docker,omitempty" yaml:"docker,omitempty"`
	Port         *int       `json:"port,omitempty" yaml:"port,omitempty"`
	RDSCluster   *string    `json:"rds_cluster,omitempty" yaml:"rds_cluster,omitempty"`
	RDSInstance  *string    `json:"rds_instance,omitempty" yaml:"rds_instance,omitempty"`
	Endpoint     *string    `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	EKS          *string    `json:"eks,omitempty" yaml:"eks,omitempty"`
	Region       *string    `json:"region,omitempty" yaml:"region,omitempty"`
	TLS          *TargetTLS `json:"tls,omitempty" yaml:"tls,omitempty"`
	*HTTPService `yaml:",inline"`
}

func (t *ProtocolTarget) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) != 0 && data[0] == '{' {
		type object ProtocolTarget
		var value object
		if err := json.Unmarshal(data, &value, json.RejectUnknownMembers(true)); err != nil {
			return err
		}
		*t = ProtocolTarget(value)
		return nil
	}
	var address Target
	if err := json.Unmarshal(data, &address); err != nil {
		return err
	}
	*t = ProtocolTarget{Address: &address}
	return nil
}

func (b Binding) resolve() (Service, error) {
	protocol, value, err := b.target()
	if err != nil {
		return Service{}, err
	}
	target := ServiceTarget{
		Address: value.Address, TLS: value.TLS, Service: value.Compose, Project: value.Project,
		File: value.File, Container: value.Docker, Port: value.Port, Region: value.Region,
		Cluster: value.RDSCluster, Instance: value.RDSInstance, Endpoint: value.Endpoint,
	}
	switch {
	case value.App != nil:
		if !*value.App {
			return Service{}, errors.New("use app: true for an app-owned HTTP listener")
		}
		target.Type = "app"
	case value.Address != nil:
		target.Type = "address"
		if target.TLS == nil && strings.HasPrefix(string(*value.Address), "https://") {
			target.TLS = &TargetTLS{}
		}
	case value.Compose != nil:
		target.Type = "compose"
	case value.Docker != nil:
		target.Type = "docker"
	case value.RDSInstance != nil || value.RDSCluster != nil:
		target.Type = "rds"
	case value.EKS != nil:
		target.Type, target.Cluster = "eks", value.EKS
	default:
		return Service{}, errors.New("choose a target for " + protocol)
	}
	if value.EKS != nil && target.Type != "eks" {
		return Service{}, errors.New("eks cannot be combined with another target")
	}
	service := Service{Name: b.Name, Protocol: &protocol, Target: &target, Public: b.Public, Inspection: b.Inspection, HTTP: value.HTTPService,
		Hostname: b.Hostname, Domain: b.Domain, Ephemeral: b.Ephemeral, RequirePostQuantum: b.RequirePostQuantum, Traffic: b.Traffic}
	if b.Access != nil {
		if *b.Access != "team" {
			return Service{}, errors.New(`access must be "team"`)
		}
		service.Access = &ServiceAccess{Team: true}
	}
	if b.PublisherAddresses {
		if b.Hostname == nil {
			return Service{}, errors.New("publisher_addresses requires an explicit public HTTP hostname")
		}
		parent := "publishers." + *b.Hostname
		service.RunAliasParent, service.CertificateScope = &parent, &parent
	}
	return service, nil
}
