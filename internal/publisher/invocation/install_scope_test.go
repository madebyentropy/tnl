package invocation

import (
	"testing"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestInstalledLocalServiceRequiresExactProjectAndEndpoint(t *testing.T) {
	project := bindLocalServiceTestProject(t, clientproject.Project{Root: t.TempDir()})
	selected := LocalService{Project: project, Name: "web", Team: TeamSelection{team: authorityv1.Team{Id: "team"}}}
	source := project.LocalPublicationIdentity()
	check := func(s controlv1.Service, hostname string) bool {
		return matchesInstallation(s, selected, "svc_web", "domain", hostname, "http")
	}
	saved := func() controlv1.Service {
		return controlv1.Service{Id: "svc_web", TeamId: "team", DomainId: new("domain"), Protocol: "http", Enabled: true,
			Endpoint: &controlv1.ServiceEndpoint{Hostname: "web.example", Port: 443, Public: true},
			Source:   &controlv1.LocalServiceSource{ProjectKey: source.Key, SourceFingerprint: source.Fingerprint, WorktreeKey: project.LocalWorktreeKey(), Service: "web"}}
	}
	if !check(saved(), "") || !check(saved(), "web.example") {
		t.Fatal("rejected the selected service with an assigned or explicit hostname")
	}
	for name, change := range map[string]func(*controlv1.Service){
		"service id":  func(s *controlv1.Service) { s.Id = "another" },
		"disabled":    func(s *controlv1.Service) { s.Enabled = false },
		"ephemeral":   func(s *controlv1.Service) { s.Ephemeral = true },
		"team":        func(s *controlv1.Service) { s.TeamId = "another" },
		"domain":      func(s *controlv1.Service) { s.DomainId = new("another") },
		"hostname":    func(s *controlv1.Service) { s.Endpoint.Hostname = "web.example.other" },
		"protocol":    func(s *controlv1.Service) { s.Protocol = "tcp" },
		"source":      func(s *controlv1.Service) { s.Source = nil },
		"project":     func(s *controlv1.Service) { s.Source.ProjectKey = "another" },
		"fingerprint": func(s *controlv1.Service) { s.Source.SourceFingerprint = "another" },
		"worktree":    func(s *controlv1.Service) { s.Source.WorktreeKey = "another" },
		"service":     func(s *controlv1.Service) { s.Source.Service = "another" },
	} {
		item := saved()
		change(&item)
		if check(item, "web.example") {
			t.Errorf("installation accepted changed %s", name)
		}
	}
}
