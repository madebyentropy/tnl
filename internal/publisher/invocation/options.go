package invocation

import (
	"context"
	"io"

	"github.com/madebyentropy/tnl/internal/client/auth"
	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	clienttelemetry "github.com/madebyentropy/tnl/internal/client/telemetry"
	"github.com/madebyentropy/tnl/internal/config"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/policy/applicationlimits"
	"github.com/madebyentropy/tnl/internal/policy/pathselection"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/publisher/target"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// PublicOptions contains selected publication inputs, independent of CLI flags.
type PublicOptions struct {
	AllowPlaintextTarget    *bool
	AllowClassicalTargetTLS *bool

	Telemetry          *clienttelemetry.Collector
	TelemetryDisabled  bool
	PreferredRegions   []string
	PathSelection      pathselection.Mode
	RequirePostQuantum *bool
	Target             string
	TargetCAFile       string
	TargetTLSName      string
	ProjectRoot        string
	Project            clientproject.Project
	Service            string
	StateDir           string
	ServerURL          string
	AccessToken        string
	PublicURL          string
	Name               string
	FallbackName       string
	Domain             string
	Team               string
	SelectedTeam       string
	Ephemeral          bool
	Demo               bool
	Anonymous          bool
	IP                 []string
	Access             *config.Access
	Limits             applicationlimits.Limits
	InspectionMode     config.InspectionMode
	Inspection         *config.Inspection
	Resolver           target.TargetResolver
	Authenticate       func(context.Context, *clientstate.Database, string, string) (*auth.Client, error)
}

type ServiceOptions struct {
	PublicOptions
	Protocol                string
	ConfiguredPrivate       bool
	TargetTLS               *bool
	EnrollmentKey           string
	PublisherIdentityID     string
	PublisherCredentialFile string
	EnrollmentInput         io.Reader
	Install                 bool
	System                  bool
	ServiceName             string
	StreamCapacity          int32
	Traffic                 *trafficlimits.Selection
	SystemStateDir          string
	ServerCAFile            string
	Installation            installedjobs.ServiceOptions
}

type ServiceEvent struct {
	State     string
	ServiceID string
	Name      string
	Target    string
	Hostname  string
	Port      int
	Protocol  string
	Public    bool
}

type ServicePresentation struct {
	Starting  func()
	Ready     func()
	Event     func(ServiceEvent) error
	Installed func([]installedjobs.Job, string) error
}

type EnrolledOptions struct {
	PublicOptions
	Protocol            string
	TargetTLS           *bool
	Enrolled            bool
	Traffic             *trafficlimits.Selection
	ReadinessPath       string
	SelectProtocol      func(controlv1.ServiceProtocol) (applicationlimits.Limits, error)
	ServicePresentation *ServicePresentation
}

type BackgroundOptions struct {
	ServiceOptions
	Open                  bool
	ServerFromConfig      bool
	InspectionModeFromCLI bool
	ReadinessPath         string
	SelectProtocol        func(string, bool) (applicationlimits.Limits, error)
}
