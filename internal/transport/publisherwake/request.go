// package publisherwake defines the request sent to a paired installation.
package publisherwake

import (
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

type Request struct {
	ID           string `json:"activation_id"`
	AssignmentID string `json:"assignment_id"`
	Reference    string `json:"reference"`
	ExpiresAt    int64  `json:"expires_at"`
}

func (a Request) Valid(now time.Time) bool {
	return opaqueid.Valid(a.ID, opaqueid.ActivationPrefix) &&
		opaqueid.Valid(a.AssignmentID, opaqueid.IntegrationAssignmentPrefix) &&
		opaqueid.Valid(a.Reference, opaqueid.IntegrationSetupPrefix) &&
		a.ExpiresAt > now.Unix() && a.ExpiresAt <= now.Add(30*time.Second).Unix()
}

type Result struct {
	ID string `json:"activation_id"`
}
