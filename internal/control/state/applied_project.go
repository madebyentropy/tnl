package state

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability/serviceaudit"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/region"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

var (
	ErrProjectConfigurationInvalid = errors.New("project configuration is invalid")
	ErrProjectConfigurationStale   = errors.New("project configuration revision changed")
	ErrProjectSourceConflict       = errors.New("project key is bound to another source")
	fingerprintPattern             = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type DeploymentSettings struct {
	PreferredRegions []string `json:"preferred_regions,omitempty"`
	Description      string   `json:"description,omitempty"`
	DomainID         string   `json:"domain_id,omitempty"`
}
type ProjectHTTPApplicationLimits struct {
	Total       *int                    `json:"total,omitempty"`
	Concurrency *int                    `json:"concurrency,omitempty"`
	Rate        *ProjectApplicationRate `json:"rate,omitempty"`
}
type ProjectApplicationRate struct {
	Count int    `json:"count"`
	Per   string `json:"per"`
	Burst *int   `json:"burst,omitempty"`
}
type ProjectTargetTLS struct {
	Hostname           string `json:"hostname"`
	CAPEM              string `json:"ca_pem,omitempty"`
	Digest             string `json:"digest"`
	HostnameFromTarget bool   `json:"hostname_from_target,omitempty"`
}
type ProjectServiceAccess struct {
	Team bool `json:"team"`
}
type ProjectServiceConfiguration struct {
	TargetDiscovery    *ProjectTargetDiscovery  `json:"target_discovery,omitempty"`
	Name               string                   `json:"name,omitempty"`
	Protocol           string                   `json:"protocol,omitempty"`
	Target             string                   `json:"target"`
	Hostname           string                   `json:"hostname,omitempty"`
	RunAliasParent     string                   `json:"publisher_alias_parent,omitempty"`
	CertificateScope   string                   `json:"certificate_scope,omitempty"`
	DomainID           string                   `json:"domain_id,omitempty"`
	Ephemeral          bool                     `json:"ephemeral,omitempty"`
	RequirePostQuantum *bool                    `json:"require_post_quantum,omitempty"`
	Traffic            *trafficlimits.Selection `json:"traffic,omitempty"`
	Public             *bool                    `json:"public,omitempty"`
	TargetTLS          *ProjectTargetTLS        `json:"target_tls,omitempty"`
	TargetSecurity     config.TargetSecurity    `json:"target_security,omitzero"`
	Access             *ProjectServiceAccess    `json:"access,omitempty"`
	HTTP               *config.HTTPService      `json:"http,omitempty"`
}
type ProjectConfiguration struct {
	Workloads map[string]ProjectWorkload `json:"workloads,omitempty"`
	// local selection omits settings; saved deployments supply them, even when empty.
	Settings *DeploymentSettings                    `json:"settings,omitempty"`
	Services map[string]ProjectServiceConfiguration `json:"services"`
	OAuth    bool                                   `json:"oauth"`
	Webhooks map[string]ProjectWebhook              `json:"webhooks"`
}
type ProjectWebhook struct {
	Service   string   `json:"service"`
	Path      string   `json:"path"`
	Provider  string   `json:"provider"`
	Delivery  string   `json:"delivery,omitempty"`
	Methods   []string `json:"methods,omitempty"`
	SourceIPs []string `json:"source_ips,omitempty"`
}
type ApplyProjectConfigurationRequest struct {
	retire                                         bool
	Via                                            string
	TeamID, ProjectKey, SourceFingerprint, ActorID string
	Source                                         *naming.GitProjectSource
	Deployment                                     string
	ServiceDeclarations                            map[string]string
	ProjectLabel                                   string
	ExpectedRevision                               int64
	Configuration                                  ProjectConfiguration
	DNSAutomation                                  bool
	TrafficDefaults, TrafficCeiling                trafficlimits.Limits
	Now                                            time.Time
}
type AppliedProjectService struct {
	Service         string `json:"service"`
	Deployment      string `json:"deployment"`
	Kind            string `json:"service_kind"`
	ServiceID       string `json:"service_id,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	DesiredRevision int64  `json:"desired_revision,string"`
	TrustRevision   int64  `json:"trust_revision,string"`
	Port            int    `json:"port,omitempty"`
	Public          bool   `json:"public,omitempty"`
}
type AppliedDeployment struct {
	DeploymentNames []string `json:"deployment_names"`
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Namespace       string   `json:"namespace"`
	DomainID        string   `json:"domain_id"`
	Public          bool     `json:"public"`
}
type AppliedProjectConfiguration struct {
	Via                 string                           `json:"via,omitempty"`
	Compute             string                           `json:"compute,omitempty"`
	Region              string                           `json:"region,omitempty"`
	Publishers          []controlv1.EnvironmentPublisher `json:"publishers,omitempty"`
	AssignmentID        string                           `json:"assignment_id,omitempty"`
	RetiredAt           *time.Time                       `json:"retired_at,omitempty"`
	TeamID              string                           `json:"team_id"`
	ProjectKey          string                           `json:"project_key"`
	SourceFingerprint   string                           `json:"source_fingerprint"`
	Revision            int64                            `json:"revision,string"`
	ConfigurationHash   string                           `json:"configuration_hash"`
	Configuration       ProjectConfiguration             `json:"configuration"`
	Services            []AppliedProjectService          `json:"services"`
	Members             []DeploymentPublisherStatus      `json:"members"`
	Deployments         []AppliedDeployment              `json:"deployments"`
	Deployment          string                           `json:"deployment"`
	ServiceDeclarations map[string]string                `json:"service_declarations"`
}

// normalize a declarative value only. server code never evaluates project files.
func NormalizeProjectConfiguration(input ProjectConfiguration) (ProjectConfiguration, string, error) {
	for _, w := range input.Webhooks {
		if w.SourceIPs != nil && len(w.SourceIPs) == 0 {
			return ProjectConfiguration{}, "", ErrProjectConfigurationInvalid
		}
	}
	for _, s := range input.Services {
		if s.HTTP != nil && s.HTTP.Access != nil && s.HTTP.Access.IP != nil && len(s.HTTP.Access.IP) == 0 {
			return ProjectConfiguration{}, "", ErrProjectConfigurationInvalid
		}
	}
	data, err := json.Marshal(input)
	if err != nil || len(data) > 512<<10 {
		return ProjectConfiguration{}, "", ErrProjectConfigurationInvalid
	}
	var c ProjectConfiguration
	if err = json.Unmarshal(data, &c); err != nil {
		return c, "", err
	}
	if c.Services == nil {
		c.Services = map[string]ProjectServiceConfiguration{}
	}
	if c.Settings != nil {
		preferences, err := region.Preferences(c.Settings.PreferredRegions)
		if err != nil {
			return c, "", ErrProjectConfigurationInvalid
		}
		if len(preferences) != 0 {
			c.Settings.PreferredRegions = preferences
		} else {
			c.Settings.PreferredRegions = nil
		}
		if len(c.Settings.Description) > 1024 || strings.ContainsAny(c.Settings.Description, "\x00\r") {
			return c, "", ErrProjectConfigurationInvalid
		}
	}
	subtrees := map[string]bool{}
	for key, s := range c.Services {
		owner := remoteDeploymentConfiguration
		if c.Settings == nil {
			owner = localProjectConfiguration
		}
		if err := normalizeAppliedProjectService(key, &s, owner); err != nil {
			return c, "", err
		}
		if s.CertificateScope != "" {
			subtrees[s.CertificateScope] = true
		}
		c.Services[key] = s
	}
	if len(subtrees) > 0 {
		for _, s := range c.Services {
			if config.PublisherAddressConflict(s.Hostname, subtrees) {
				return c, "", ErrProjectConfigurationInvalid
			}
		}
	}
	if err = normalizeAppliedProjectIntegrations(&c); err != nil {
		return c, "", err
	}
	if err = normalizeProjectWorkloads(&c); err != nil {
		return c, "", err
	}
	if c.Settings == nil {
		for name, service := range c.Services {
			c.Services[name] = localServiceDeclaration(service)
		}
		c.OAuth, c.Webhooks = false, map[string]ProjectWebhook{}
	}
	data, err = json.Marshal(c)
	if err != nil {
		return c, "", err
	}
	if len(data) > 512<<10 {
		return c, "", ErrProjectConfigurationInvalid
	}
	hash := sha256.Sum256(data)
	return c, hex.EncodeToString(hash[:]), nil
}

func appliedProjectContext(team, key string) string { return "applied-project/" + team + "/" + key }

// PushEnvironment checks the selection before opening a transaction, including
// for empty environments and same-content retries. retirement uses local.
func (d *Database) PushEnvironment(ctx context.Context, r ApplyProjectConfigurationRequest) (AppliedProjectConfiguration, error) {
	if (r.Deployment == "local") != (r.Via == "") {
		return AppliedProjectConfiguration{}, ErrProjectConfigurationInvalid
	}
	clock := newAuthorizationClock(r.Now)
	return retryWorkloadPolicyApply(ctx, func() (AppliedProjectConfiguration, error) {
		return d.applyProjectConfigurationAttempt(ctx, r, clock)
	})
}

// each attempt normalizes a fresh copy of caller intent. resolved domain defaults,
// signed assertion consumption, and mutation times never leak across rollbacks.
func (d *Database) applyProjectConfigurationAttempt(ctx context.Context, r ApplyProjectConfigurationRequest, clock authorizationClock) (result AppliedProjectConfiguration, retErr error) {
	if r.Source != nil {
		identity, err := r.Source.Identity()
		if err != nil {
			return result, ErrProjectConfigurationInvalid
		}
		r.SourceFingerprint = identity.Fingerprint
		if r.ProjectLabel == "" {
			r.ProjectLabel = identity.Label
		}
	}
	if !naming.ValidProjectKey(r.ProjectKey) || !naming.ValidServiceName(r.Deployment) || r.ServiceDeclarations == nil || r.SourceFingerprint != "" && !fingerprintPattern.MatchString(r.SourceFingerprint) || r.ExpectedRevision < 0 || r.ExpectedRevision == 1<<63-1 {
		return result, ErrProjectConfigurationInvalid
	}
	for name, protocol := range r.ServiceDeclarations {
		if !naming.ValidServiceName(name) || !config.ValidProtocol(protocol) {
			return result, ErrProjectConfigurationInvalid
		}
	}
	if r.Deployment == "local" && (r.Configuration.Settings != nil || len(r.Configuration.Workloads) != 0) ||
		r.Deployment != "local" && (r.Configuration.Settings == nil || r.Configuration.OAuth || len(r.Configuration.Webhooks) != 0) {
		return result, ErrProjectConfigurationInvalid
	}
	tx, err := d.beginServiceAccess(ctx, pgx.TxOptions{})
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "apply project configuration", &retErr)()
	q := controlstatedb.New(tx)
	if _, err = q.LockLocalTeamForSession(ctx, r.TeamID); err != nil {
		return result, publisherLookupError(err, ErrServiceAccess)
	}
	member, err := serviceMembershipUnderTeamGuard(ctx, tx, r.TeamID, r.ActorID, clock)
	if err != nil {
		return result, err
	}
	if err = member.requireAdministrator(ctx); err != nil {
		return result, err
	}
	var integrationID string
	if r.Via != "" {
		integration, err := integrationForPush(ctx, tx, member, r.Via)
		if err != nil {
			return result, err
		}
		integrationID = integration.ID
		r.Configuration.Services = maps.Clone(r.Configuration.Services)
		for key, service := range r.Configuration.Services {
			// portable app publishers can have an exact alias. integration
			// publishers require the dedicated wildcard for the whole pool.
			if service.RunAliasParent != "" && service.CertificateScope == "" {
				return result, ErrProjectConfigurationInvalid
			}
			if service.TargetDiscovery == nil {
				continue
			}
			selector := *service.TargetDiscovery
			if integration.Provider != "aws" || selector.Region != "" && selector.Region != integration.Region {
				return result, ErrProjectConfigurationInvalid
			}
			selector.Region = integration.Region
			service.TargetDiscovery = &selector
			r.Configuration.Services[key] = service
		}
	}
	c, _, err := NormalizeProjectConfiguration(r.Configuration)
	if err != nil {
		return result, err
	}
	for name, service := range c.Services {
		if r.ServiceDeclarations[name] != service.Protocol {
			return result, ErrProjectConfigurationInvalid
		}
	}
	for _, policy := range c.Workloads {
		if policy.Deployment != r.Deployment {
			return result, ErrProjectConfigurationInvalid
		}
	}
	commit := func() error {
		return finishServiceCreation(ctx, tx, r.TeamID, r.ActorID, member, nil, clock)
	}
	if err = lockProjectSource(ctx, tx, r.TeamID, r.ProjectKey); err != nil {
		return result, err
	}
	if r.SourceFingerprint == "" {
		row, err := q.LockAppliedProject(ctx, controlstatedb.LockAppliedProjectParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
		if errors.Is(err, pgx.ErrNoRows) {
			if r.retire {
				return result, err
			}
			return result, ErrProjectConfigurationInvalid
		}
		if err != nil {
			return result, err
		}
		r.SourceFingerprint = row.SourceFingerprint
	}
	if err = checkLocalProjectSource(ctx, tx, r.TeamID, r.ProjectKey, r.SourceFingerprint); err != nil {
		return result, err
	}
	if r.ProjectLabel == "" {
		r.ProjectLabel = r.ProjectKey
	}
	if !validProjectDNSLabel(r.ProjectLabel) {
		return result, ErrProjectConfigurationInvalid
	}
	c, err = resolveDeploymentDomain(ctx, tx, r.TeamID, r.ProjectKey, r.Deployment, c)
	if err != nil {
		return result, err
	}
	if err = SetServiceAuditActor(ctx, tx, r.ActorID); err != nil {
		return result, err
	}
	defaults, ceiling := r.TrafficDefaults, r.TrafficCeiling
	if defaults == (trafficlimits.Limits{}) {
		defaults = trafficlimits.Default()
	}
	if ceiling == (trafficlimits.Limits{}) {
		ceiling = trafficlimits.Ceiling()
	}
	for _, s := range c.Services {
		if s.Traffic != nil {
			if _, err = s.Traffic.Resolve(defaults, ceiling); err != nil {
				return result, ErrProjectConfigurationInvalid
			}
		}
	}
	row, err := q.LockAppliedProject(ctx, controlstatedb.LockAppliedProjectParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
	if errors.Is(err, pgx.ErrNoRows) {
		if r.ExpectedRevision != 0 {
			return result, ErrProjectConfigurationStale
		}
		data, _ := json.Marshal(appliedProjectRecord{})
		sealed, e := d.storageKey.Seal(appliedProjectContext(r.TeamID, r.ProjectKey), data)
		if e != nil {
			return result, e
		}
		_, err = tx.Exec(ctx, `INSERT INTO control.applied_projects(team_id,project_key,source_fingerprint,configuration_ciphertext,storage_key_id,created_by_identity_id,updated_at,project_label) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, r.TeamID, r.ProjectKey, r.SourceFingerprint, sealed, d.storageKey.CurrentID(), r.ActorID, r.Now, r.ProjectLabel)
		if err != nil {
			return result, err
		}
		row, err = q.LockAppliedProject(ctx, controlstatedb.LockAppliedProjectParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
	}
	if err != nil {
		return result, err
	}
	if row.SourceFingerprint != r.SourceFingerprint {
		return result, ErrProjectSourceConflict
	}
	if row.RetiredAt.Valid && r.retire {
		if r.ExpectedRevision != row.Revision && r.ExpectedRevision != row.Revision-1 {
			return result, ErrProjectConfigurationStale
		}
		result, err = d.appliedProjectStatus(ctx, tx, row, r.Deployment, c)
		if err != nil {
			return result, err
		}
		return result, commit()
	}
	record, err := d.openAppliedProjectRecord(row)
	if err != nil {
		return result, err
	}
	old := record.Deployments[r.Deployment]
	deployments, err := q.ListProjectDeployments(ctx, controlstatedb.ListProjectDeploymentsParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
	if err != nil {
		return result, err
	}
	serving := map[string]ProjectServiceConfiguration{}
	managedDeployments := map[string]bool{}
	var deploymentID string
	var deploymentRevision int64
	current := true
	for _, g := range deployments {
		if g.Name != r.Deployment && !r.retire {
			continue
		}
		if g.Name == r.Deployment {
			deploymentID, deploymentRevision = g.ID, g.Revision
		}
		managedDeployments[g.ID] = true
		if !r.retire {
			// keep assignment authority outside the configuration snapshots.
			// older serving processes decode those snapshots strictly.
			var assigned string
			if err = tx.QueryRow(ctx, `SELECT COALESCE((SELECT integration_id FROM control.integration_assignments
				WHERE environment_id=$1 AND revoked_at IS NULL),'')`, g.ID).Scan(&assigned); err != nil {
				return result, err
			}
			if assigned != "" && integrationID == "" {
				return result, ErrServiceAccess
			}
			if assigned != integrationID {
				current = false
			}
		}
		snapshot, err := d.openDeploymentConfiguration(g)
		if err != nil {
			return result, err
		}
		if c.Settings != nil && !reflect.DeepEqual(snapshot, projectDeploymentConfiguration(g.Namespace, c)) {
			current = false
		}
		for name, service := range snapshot.Services {
			if _, exists := serving[name]; exists && !r.retire {
				return result, ErrServiceConflict
			}
			serving[name] = service
		}
	}
	if c.Settings != nil && deploymentID == "" {
		current = false
	}
	if reflect.DeepEqual(old, c) && reflect.DeepEqual(record.ServiceDeclarations, r.ServiceDeclarations) && current && !r.retire && !row.RetiredAt.Valid {
		if r.ExpectedRevision > row.Revision {
			return result, ErrProjectConfigurationStale
		}
		if integrationID != "" {
			if err := saveBindingRevisions(ctx, tx, deploymentID, deploymentRevision, c.Services); err != nil {
				return result, err
			}
		}
		result, err = d.appliedProjectStatus(ctx, tx, row, r.Deployment, c)
		if err != nil {
			return result, err
		}
		return result, commit()
	}
	if row.Revision != r.ExpectedRevision {
		return result, ErrProjectConfigurationStale
	}
	next := row.Revision + 1
	if err = lockAppliedProjectPublications(ctx, tx, r.TeamID, r.ProjectKey); err != nil {
		return result, err
	}
	var namespaces deploymentNamespaces
	if c.Settings != nil {
		namespace := ""
		for _, deployment := range deployments {
			if deployment.Name == r.Deployment {
				namespace = deployment.Namespace
			}
		}
		namespaces, err = d.lockDeploymentConfigurationNames(ctx, tx, r.TeamID, row.ProjectLabel, r.Deployment, namespace, c, integrationID != "")
		if err != nil {
			return result, err
		}
	}
	// live serving snapshots protect remote bindings, including runtime-created
	// siblings. local desired input protects deferred local bindings. deleted
	// deployments' desired snapshots remain history, not retained bindings.
	var retained []map[string]ProjectServiceConfiguration
	if !r.retire {
		if r.Deployment != "local" {
			retained = append(retained, record.Deployments["local"].Services)
		}
		for _, g := range deployments {
			if managedDeployments[g.ID] {
				continue
			}
			snapshot, err := d.openDeploymentConfiguration(g)
			if err != nil {
				return result, err
			}
			retained = append(retained, snapshot.Services)
		}
	}
	for _, services := range retained {
		for name, service := range services {
			if r.ServiceDeclarations[name] != service.Protocol {
				return result, ErrProjectManaged
			}
		}
	}
	workloadSessions, err := lockWorkloadPolicySessions(ctx, tx, r.TeamID, r.ProjectKey)
	if err != nil {
		return result, err
	}
	for _, name := range sortedProjectKeys(r.ServiceDeclarations) {
		var conflict bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM control.project_services declaration
			JOIN control.applied_project_services binding ON binding.team_id=declaration.team_id
			AND binding.project_key=declaration.project_key AND binding.service=declaration.name
			WHERE declaration.team_id=$1 AND declaration.project_key=$2 AND declaration.name=$3
			AND declaration.protocol<>$4 AND ((binding.deployment_id IS NULL AND $6<>'local') OR
			(binding.deployment_id IS NOT NULL AND NOT(binding.deployment_id=ANY($5::text[])))))`,
			r.TeamID, r.ProjectKey, name, r.ServiceDeclarations[name], sortedProjectKeys(managedDeployments), r.Deployment).Scan(&conflict); err != nil {
			return result, err
		}
		if conflict {
			return result, ErrProjectManaged
		}
		if err = q.SaveProjectServiceDeclaration(ctx, controlstatedb.SaveProjectServiceDeclarationParams{
			TeamID: r.TeamID, ProjectKey: r.ProjectKey, Name: name, Protocol: r.ServiceDeclarations[name],
		}); err != nil {
			return result, err
		}
	}
	reassigned := false
	changedDeployments := map[string]bool{}
	if c.Settings != nil {
		name := r.Deployment
		id := deploymentID
		if id == "" {
			id, err = opaqueid.New("dpl_")
			if err != nil {
				return result, err
			}
			_, err = tx.Exec(ctx, `INSERT INTO control.deployments(id,team_id,project_key,name,description) VALUES($1,$2,$3,$4,$5)`, id, r.TeamID, r.ProjectKey, name, c.Settings.Description)
		} else {
			_, err = tx.Exec(ctx, `UPDATE control.deployments SET description=$2 WHERE id=$1`, id, c.Settings.Description)
		}
		if err != nil {
			return result, err
		}
		deploymentID = id
		if err = namespaces.claim(ctx, tx, r, id, name, *c.Settings); err != nil {
			return result, err
		}
		if r.Via != "" {
			reassigned, err = assignIntegration(ctx, tx, r.TeamID, r.ProjectKey, id, integrationID, clock.current())
			if err != nil {
				return result, err
			}
		}
		if reassigned || old.Settings == nil || !reflect.DeepEqual(*old.Settings, *c.Settings) {
			changedDeployments[id] = true
		}
	}
	existing, err := q.ListAppliedProjectServices(ctx, controlstatedb.ListAppliedProjectServicesParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
	if err != nil {
		return result, err
	}
	saved := map[string]controlstatedb.ControlAppliedProjectService{}
	existing = slices.DeleteFunc(existing, func(s controlstatedb.ControlAppliedProjectService) bool {
		return s.DeploymentID.Valid && !managedDeployments[s.DeploymentID.String] || !s.DeploymentID.Valid && r.Deployment != "local"
	})
	for _, s := range existing {
		if _, exists := saved[s.Service]; exists && !r.retire {
			return result, ErrServiceConflict
		}
		saved[s.Service] = s
	}
	for _, s := range existing {
		declared, ok := c.Services[s.Service]
		previous := old.Services[s.Service]
		if s.DeploymentID.Valid {
			previous = serving[s.Service]
		}
		if !ok {
			if err = d.removeAppliedService(ctx, tx, q, s, r.Now); err != nil {
				return result, err
			}
			delete(saved, s.Service)
		} else if reassigned || !sameAppliedPublication(previous, declared) {
			if err = d.revokeAppliedServicePublishers(ctx, tx, q, s, r.Now); err != nil {
				return result, err
			}
		}
	}
	for _, key := range sortedProjectKeys(c.Services) {
		s := c.Services[key]
		entry, found := saved[key]
		previous := old.Services[key]
		if entry.DeploymentID.Valid {
			previous = serving[key]
		}
		definitionChanged := !found || !reflect.DeepEqual(previous, s)
		if !found {
			entry = controlstatedb.ControlAppliedProjectService{TeamID: r.TeamID, ProjectKey: r.ProjectKey, Service: key}
			if r.Deployment != "local" {
				entry.DeploymentID = text(deploymentID)
			}
			// local resources are created by the normal per-worktree runtime.
			if r.Deployment != "local" {
				id, e := d.createAppliedService(ctx, tx, q, r, key, entry.DeploymentID.String, s, true)
				if e != nil {
					return result, e
				}
				entry.ServiceID = text(id)
			}
			_, err = tx.Exec(ctx, `INSERT INTO control.applied_project_services(team_id,project_key,service,deployment_id,service_id,desired_revision) VALUES($1,$2,$3,$4,$5,$6)`, r.TeamID, r.ProjectKey, key, entry.DeploymentID, entry.ServiceID, next)
			if err != nil {
				return result, err
			}
		} else {
			previousDeployment := entry.DeploymentID
			entry.DeploymentID = nullableText(deploymentID)
			if entry.ServiceID.Valid && definitionChanged {
				if err = d.updateAppliedService(ctx, tx, q, entry.ServiceID.String, entry.DeploymentID.String, s, entry.DeploymentID.Valid, r.Now); err != nil {
					return result, err
				}
			}
			_, err = tx.Exec(ctx, `UPDATE control.applied_project_services SET desired_revision=$4,deployment_id=$5 WHERE team_id=$1 AND project_key=$2 AND service=$3 AND deployment_id IS NOT DISTINCT FROM $6`, r.TeamID, r.ProjectKey, key, next, entry.DeploymentID, previousDeployment)
			if err != nil {
				return result, err
			}
		}
		if err = d.reconcileAppliedVisitorGrant(ctx, tx, entry, r.ActorID, s.Access != nil && s.Access.Team, r.Now); err != nil {
			return result, err
		}
		if entry.ServiceID.Valid && entry.DeploymentID.Valid {
			if err = d.ensureServiceEndpoint(ctx, tx, entry.ServiceID.String, entry.DeploymentID.String, r.ActorID, namespaces, s, r.DNSAutomation, r.Now); err != nil {
				return result, err
			}
		}
		if entry.DeploymentID.Valid && r.Via == "" {
			if err = d.reconcileAppliedPublisherGrants(ctx, tx, q, entry, r.ActorID, r.Now); err != nil {
				return result, err
			}
		}
		if entry.ServiceID.Valid {
			if err = RecordServiceAudit(ctx, tx, serviceaudit.Event{TeamID: r.TeamID, ServiceID: entry.ServiceID.String, ServiceKind: "service", EventType: "apply", OccurredAt: r.Now, ActorIdentityID: r.ActorID, ConfigurationRevision: next}, fmt.Sprintf("%s/%d", r.ProjectKey, next)); err != nil {
				return result, err
			}
		}
	}
	for _, g := range deployments {
		if !managedDeployments[g.ID] {
			continue
		}
		if c.Settings == nil {
			changedDeployments[g.ID] = true
			if err = d.removeDeploymentPublisher(ctx, tx, q, g.ID, r.Now); err != nil {
				return result, err
			}
		}
	}
	if r.Deployment == "local" {
		if err = d.reconcileProjectLocalRealizations(ctx, tx, q, r, c); err != nil {
			return result, err
		}
	}
	if err = q.RemoveProjectServiceDeclarations(ctx, controlstatedb.RemoveProjectServiceDeclarationsParams{
		TeamID: r.TeamID, ProjectKey: r.ProjectKey, Names: sortedProjectKeys(r.ServiceDeclarations),
	}); err != nil {
		return result, err
	}
	if c.Settings != nil {
		if err = d.saveDeploymentConfiguration(ctx, tx, deploymentID, c); err != nil {
			return result, err
		}
	}
	newServices, err := q.ListAppliedProjectServices(ctx, controlstatedb.ListAppliedProjectServicesParams{TeamID: r.TeamID, ProjectKey: r.ProjectKey})
	if err != nil {
		return result, err
	}
	if err = recordAppliedDeploymentConfiguration(ctx, tx, existing, newServices, changedDeployments, r.ActorID, next, r.Now); err != nil {
		return result, err
	}
	if r.retire {
		record.Deployments = map[string]ProjectConfiguration{"local": c}
	} else {
		record.Deployments[r.Deployment] = c
	}
	record.ServiceDeclarations = r.ServiceDeclarations
	policies, err := record.workloads(ctx, q, row)
	if err != nil {
		return result, err
	}
	if err = reconcileWorkloadPolicies(ctx, tx, r, ProjectConfiguration{Workloads: policies}, workloadSessions); err != nil {
		return result, err
	}
	data, err := json.Marshal(record)
	if err != nil {
		return result, err
	}
	if len(data) > 16<<20 {
		return result, ErrProjectConfigurationInvalid
	}
	digest := sha256.Sum256(data)
	hash := hex.EncodeToString(digest[:])
	sealed, err := d.storageKey.Seal(appliedProjectContext(r.TeamID, r.ProjectKey), data)
	if err != nil {
		return result, err
	}
	_, err = tx.Exec(ctx, `UPDATE control.applied_projects SET revision=$3,configuration_hash=$4,configuration_ciphertext=$5,storage_key_id=$6,updated_at=$7,retired_at=CASE WHEN $8::boolean THEN $7::timestamptz ELSE NULL END WHERE team_id=$1 AND project_key=$2`, r.TeamID, r.ProjectKey, next, hash, sealed, d.storageKey.CurrentID(), r.Now, r.retire)
	if err != nil {
		return result, err
	}
	row.Revision, row.ConfigurationHash = next, hash
	row.RetiredAt.Valid = r.retire
	if r.retire {
		row.RetiredAt = timestamptz(r.Now)
	}
	row.ConfigurationCiphertext, row.StorageKeyID = sealed, d.storageKey.CurrentID()
	result, err = d.appliedProjectStatus(ctx, tx, row, r.Deployment, c)
	if err != nil {
		return result, err
	}
	return result, commit()
}

func sortedProjectKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func projectConstraintError(err error) error {
	var p *pgconn.PgError
	if errors.As(err, &p) && p.Code == "23505" {
		return ErrServiceConflict
	}
	return err
}

func (d *Database) GetProjectConfiguration(ctx context.Context, team, key, actor, deployment string) (result AppliedProjectConfiguration, retErr error) {
	if !naming.ValidServiceName(deployment) && !opaqueid.Valid(deployment, "dpl_") {
		return result, ErrProjectConfigurationInvalid
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "get project configuration", &retErr)()
	q := controlstatedb.New(tx)
	if err = deploymentRead.team(ctx, q, team); err != nil {
		return result, publisherLookupError(err, ErrServiceAccess)
	}
	clock := newAuthorizationClock(time.Now())
	member, err := serviceMembershipUnderTeamGuard(ctx, tx, team, actor, clock)
	if err != nil {
		return result, err
	}
	if err := member.requireAdministrator(ctx); err != nil {
		return result, err
	}
	row, err := deploymentRead.project(ctx, q, team, key)
	if err != nil {
		return result, err
	}
	if deployment != "local" {
		selected, err := deploymentRead.selectDeployment(ctx, q, team, key, deployment)
		if err != nil && (!errors.Is(err, pgx.ErrNoRows) || opaqueid.Valid(deployment, "dpl_")) {
			return result, err
		}
		if err == nil {
			deployment = selected.Name
		}
	}
	c, err := d.openAppliedProject(row, deployment)
	if errors.Is(err, pgx.ErrNoRows) {
		c, _, err = NormalizeProjectConfiguration(ProjectConfiguration{})
	}
	if err != nil {
		return result, err
	}
	result, err = d.appliedProjectStatus(ctx, tx, row, deployment, c)
	if err != nil {
		return result, err
	}
	if err := recheckServiceMembership(ctx, tx, team, actor, member, clock); err != nil {
		return AppliedProjectConfiguration{}, err
	}
	return result, tx.Commit(ctx)
}

func (d *Database) appliedProjectStatus(ctx context.Context, tx pgx.Tx, row controlstatedb.ControlAppliedProject, selection string, c ProjectConfiguration) (AppliedProjectConfiguration, error) {
	result := AppliedProjectConfiguration{Deployment: selection, TeamID: row.TeamID, ProjectKey: row.ProjectKey, SourceFingerprint: row.SourceFingerprint, Revision: row.Revision, ConfigurationHash: row.ConfigurationHash, Configuration: c, Services: []AppliedProjectService{}, Members: []DeploymentPublisherStatus{}, Deployments: []AppliedDeployment{}}
	result.RetiredAt = optionalTime(row.RetiredAt)
	record, err := d.openAppliedProjectRecord(row)
	if err != nil {
		return result, err
	}
	result.ServiceDeclarations = record.ServiceDeclarations
	deployments, err := controlstatedb.New(tx).ListProjectDeployments(ctx, controlstatedb.ListProjectDeploymentsParams{TeamID: row.TeamID, ProjectKey: row.ProjectKey})
	if err != nil {
		return result, err
	}
	deploymentNames := map[string]string{}
	for _, deployment := range deployments {
		deploymentNames[deployment.ID] = deployment.Name
	}
	rows, err := controlstatedb.New(tx).ListAppliedProjectServices(ctx, controlstatedb.ListAppliedProjectServicesParams{TeamID: row.TeamID, ProjectKey: row.ProjectKey})
	if err != nil {
		return result, err
	}
	for _, s := range rows {
		deployment := "local"
		if s.DeploymentID.Valid {
			deployment = deploymentNames[s.DeploymentID.String]
		}
		if deployment != selection {
			continue
		}
		v := AppliedProjectService{Service: s.Service, Deployment: deployment, Kind: "local", DesiredRevision: s.DesiredRevision}
		if s.DeploymentID.Valid {
			v.Deployment = deploymentNames[s.DeploymentID.String]
		}
		if s.ServiceID.Valid {
			v.Kind, v.ServiceID = "service", s.ServiceID.String
			if err = tx.QueryRow(ctx, `SELECT trust_revision,certificate_hostname,COALESCE(service_port,0),public FROM control.services WHERE id=$1`, v.ServiceID).Scan(&v.TrustRevision, &v.Hostname, &v.Port, &v.Public); err != nil {
				return result, err
			}
		}
		result.Services = append(result.Services, v)
	}
	result.Members, err = listDeploymentPublisherStatus(ctx, tx, row.TeamID, row.ProjectKey)
	if err != nil {
		return result, err
	}
	result.Members = slices.DeleteFunc(result.Members, func(member DeploymentPublisherStatus) bool { return member.DeploymentName != selection })
	for _, deployment := range deployments {
		if deployment.Name != selection {
			continue
		}
		if err := tx.QueryRow(ctx, `SELECT a.id,i.name,i.compute,i.region FROM control.integration_assignments a
			JOIN control.integrations i ON i.id=a.integration_id AND i.removed_at IS NULL
			WHERE a.environment_id=$1 AND a.revoked_at IS NULL`,
			deployment.ID).Scan(&result.AssignmentID, &result.Via, &result.Compute, &result.Region); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return result, err
		}
		if result.AssignmentID != "" {
			result.Publishers, err = environmentPublishers(ctx, tx, result.AssignmentID, time.Now().UTC())
			if err != nil {
				return result, err
			}
		}
		var names []string
		if err := tx.QueryRow(ctx, `SELECT array_agg(name ORDER BY name) FROM control.deployment_names WHERE deployment_id=$1`, deployment.ID).Scan(&names); err != nil {
			return result, err
		}
		public := false
		for _, service := range result.Services {
			public = public || service.Public
		}
		result.Deployments = append(result.Deployments, AppliedDeployment{ID: deployment.ID, Name: deployment.Name, DeploymentNames: names, Namespace: deployment.Namespace, DomainID: deployment.DomainID.String, Public: public})
	}
	return result, err
}
