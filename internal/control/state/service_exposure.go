package state

import (
	"reflect"

	"github.com/madebyentropy/tnl/internal/config"
)

// only an explicit service binding can enable public endpoint access.
func projectServicePublic(service ProjectServiceConfiguration) bool {
	return service.Public != nil && *service.Public
}

// endpoint settings remain with control's validated endpoint owner, not a
// publisher's serving definition. desired reconciliation retains the full value.
func appliedPublicationConfiguration(service ProjectServiceConfiguration) ProjectServiceConfiguration {
	service.Public = nil
	service.Hostname = ""
	service.DomainID = ""
	service.CertificateScope = ""
	if service.HTTP != nil {
		http := *service.HTTP
		http.Routing = nil
		service.HTTP = &http
		if config.HTTPRequestPolicy(&http) == nil && http.Readiness == nil && len(http.Paths) == 0 && http.Open == nil {
			service.HTTP = nil
		}
	}
	return service
}

// only changes to the serving definition replace existing publication authority.
func sameAppliedPublication(previous, current ProjectServiceConfiguration) bool {
	previous.RequirePostQuantum = new(config.VisitorPostQuantumRequired(previous.RequirePostQuantum))
	current.RequirePostQuantum = new(config.VisitorPostQuantumRequired(current.RequirePostQuantum))
	// changing the wildcard grant fences old publisher runs; endpoint-only
	// edits leave the run's captured grant and certificate authority unchanged.
	return previous.CertificateScope == current.CertificateScope &&
		reflect.DeepEqual(appliedPublicationConfiguration(previous), appliedPublicationConfiguration(current))
}
