// package microvm owns the small wire contract between control, the
// customer-owned launcher and the restored publisher's run hook.
package microvm

import (
	"regexp"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
)

type Activation struct {
	ID           string `json:"activation_id"`
	AssignmentID string `json:"assignment_id"`
	Reference    string `json:"reference"`
	ExpiresAt    int64  `json:"expires_at"`
}

func (a Activation) Valid(now time.Time) bool {
	return opaqueid.Valid(a.ID, opaqueid.ActivationPrefix) &&
		opaqueid.Valid(a.AssignmentID, opaqueid.IntegrationAssignmentPrefix) &&
		opaqueid.Valid(a.Reference, opaqueid.IntegrationSetupPrefix) &&
		a.ExpiresAt > now.Unix() && a.ExpiresAt <= now.Add(5*time.Minute).Unix()
}

type Request struct {
	Activation
	Action  string `json:"action"`
	MicroVM string `json:"microvm_id,omitempty"`
}

type Result struct {
	Status  string `json:"status"`
	MicroVM string `json:"microvm_id,omitempty"`
}

var vmID = regexp.MustCompile(`^microvm-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidID(value string) bool { return vmID.MatchString(value) }
