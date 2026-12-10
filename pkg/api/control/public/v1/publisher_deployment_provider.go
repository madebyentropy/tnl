package controlv1

import "regexp"

// PublisherDeploymentReportProvider is a self-reported provider label.
type PublisherDeploymentReportProvider string

// Aws retains the existing aws deployment-report label.
const Aws PublisherDeploymentReportProvider = "aws"

var publisherDeploymentProvider = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$`)

// Valid checks the provider label's contract-defined syntax, not cloud identity.
func (p PublisherDeploymentReportProvider) Valid() bool {
	return publisherDeploymentProvider.MatchString(string(p))
}
