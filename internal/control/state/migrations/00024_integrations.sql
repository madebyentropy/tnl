-- +goose Up
SET LOCAL lock_timeout = '5s';

-- the installation is provider evidence, not team authority. a stack can
-- report before anyone has created the corresponding integration.
CREATE TABLE control.integration_installations (
    id text PRIMARY KEY,
    team_id text NOT NULL REFERENCES control.teams(id),
    requested_name text NOT NULL,
    requested_integration_id text,
    provider text NOT NULL,
    compute text NOT NULL,
    account_id text NOT NULL,
    region text NOT NULL,
    resource_id text NOT NULL CHECK (resource_id <> ''),
    runtime_identity text NOT NULL CHECK (runtime_identity <> ''),
    runtime_role_id text NOT NULL,
    compute_resource text NOT NULL,
    launcher_arn text NOT NULL,
    verified_at timestamptz NOT NULL,
    approve_before timestamptz NOT NULL CHECK (approve_before > verified_at),
    CHECK ((compute = 'microvm') = (launcher_arn <> '')),
    UNIQUE (id,team_id,provider,compute,account_id,region,resource_id),
    UNIQUE (resource_id,verified_at)
);

CREATE TABLE control.integrations (
    id text PRIMARY KEY,
    team_id text NOT NULL REFERENCES control.teams(id),
    name text NOT NULL CHECK (name ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    provider text NOT NULL,
    compute text NOT NULL,
    account_id text NOT NULL,
    region text NOT NULL,
    created_by text NOT NULL REFERENCES control.identities(id),
    created_at timestamptz NOT NULL,
    installation_id text UNIQUE,
    resource_id text,
    approved_by text REFERENCES control.identities(id),
    approved_at timestamptz,
    removed_at timestamptz,
    CHECK ((provider='host' AND compute='host' AND account_id='' AND region='') OR
           (provider='aws' AND compute IN ('microvm','ecs') AND account_id ~ '^[0-9]{12}$' AND region<>'')),
    CHECK (num_nonnulls(installation_id,resource_id,approved_by,approved_at) IN (0,4)),
    UNIQUE (id,team_id),
    FOREIGN KEY (installation_id,team_id,provider,compute,account_id,region,resource_id)
        REFERENCES control.integration_installations(id,team_id,provider,compute,account_id,region,resource_id)
);
CREATE UNIQUE INDEX integrations_active_name ON control.integrations(team_id,name) WHERE removed_at IS NULL;
CREATE UNIQUE INDEX integrations_active_resource ON control.integrations(resource_id) WHERE removed_at IS NULL;
ALTER TABLE control.integration_installations ADD FOREIGN KEY (requested_integration_id,team_id)
    REFERENCES control.integrations(id,team_id);
CREATE INDEX integration_pending_review ON control.integration_installations(requested_integration_id,verified_at DESC,id)
    WHERE requested_integration_id IS NOT NULL;

-- permission to assign infrastructure belongs to a membership, never a
-- reusable email address, team slug, project name or visitor grant.
CREATE TABLE control.integration_users (
    team_id text NOT NULL,
    integration_id text NOT NULL,
    membership_id text NOT NULL,
    granted_by text NOT NULL REFERENCES control.identities(id),
    granted_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (integration_id,membership_id),
    FOREIGN KEY (integration_id,team_id) REFERENCES control.integrations(id,team_id),
    FOREIGN KEY (membership_id,team_id) REFERENCES control.team_memberships(id,team_id)
);

-- reuse the saved environment and its service bindings. replacing the
-- integration always retires the old assignment, including on A -> B -> A.
CREATE TABLE control.integration_assignments (
    id text PRIMARY KEY,
    integration_id text NOT NULL,
    team_id text NOT NULL,
    project_key text NOT NULL,
    environment_id text NOT NULL,
    assigned_at timestamptz NOT NULL,
    revoked_at timestamptz,
    UNIQUE (id,integration_id),
    FOREIGN KEY (integration_id,team_id) REFERENCES control.integrations(id,team_id),
    FOREIGN KEY (environment_id,team_id,project_key) REFERENCES control.deployments(id,team_id,project_key)
);
CREATE UNIQUE INDEX integration_assignment_current ON control.integration_assignments(environment_id) WHERE revoked_at IS NULL;
CREATE INDEX integration_assignment_by_owner ON control.integration_assignments(integration_id) WHERE revoked_at IS NULL;

-- a missing registration or expired publisher lease is not evidence that
-- a VM stopped. even a lost launcher reply must retain this slot.
CREATE TABLE control.microvm_activations (
    id text PRIMARY KEY,
    assignment_id text NOT NULL REFERENCES control.integration_assignments(id),
    requested_at timestamptz NOT NULL,
    launch_before timestamptz NOT NULL CHECK (launch_before > requested_at),
    next_action_at timestamptz NOT NULL,
    microvm_id text,
    draining_at timestamptz,
    terminated_at timestamptz,
    CHECK (draining_at IS NULL OR microvm_id IS NOT NULL)
);
CREATE UNIQUE INDEX microvm_activation_current ON control.microvm_activations(assignment_id) WHERE terminated_at IS NULL;

-- the guest can prepare a second service without waking another publisher.
-- keep only the latest demand per service, never per visitor.
CREATE TABLE control.microvm_service_demand (
    service_id text PRIMARY KEY REFERENCES control.services(id) ON DELETE CASCADE,
    activation_id text NOT NULL REFERENCES control.microvm_activations(id),
    requested_at timestamptz NOT NULL
);

-- one process key per verified compute instance. an ECS task may serve
-- several assignments; a restored VM is tied to one activation for life.
CREATE TABLE control.integration_publishers (
    publisher_identity_id text PRIMARY KEY,
    key_id text NOT NULL,
    key_digest bytea NOT NULL UNIQUE CHECK (octet_length(key_digest)=32),
    display_id text NOT NULL UNIQUE CHECK (display_id ~ '^p-[a-z2-7]{12}$'),
    integration_id text NOT NULL,
    team_id text NOT NULL,
    compute_id text NOT NULL CHECK (compute_id<>''),
    activation_id text UNIQUE REFERENCES control.microvm_activations(id),
    verified_at timestamptz NOT NULL,
    lease_expires_at timestamptz NOT NULL CHECK (lease_expires_at>verified_at),
    UNIQUE (integration_id,compute_id),
    UNIQUE (publisher_identity_id,integration_id),
    FOREIGN KEY (integration_id,team_id) REFERENCES control.integrations(id,team_id),
    FOREIGN KEY (publisher_identity_id,team_id) REFERENCES control.publisher_identities(id,team_id),
    FOREIGN KEY (key_id,publisher_identity_id) REFERENCES control.publisher_identity_keys(id,publisher_identity_id)
);

-- reuse the expiring, non-service-scoped credential slot referenced by
-- service_runs. no management, connector or per-service grants are created.
CREATE TABLE control.integration_publisher_scopes (
    publisher_identity_id text NOT NULL,
    integration_id text NOT NULL,
    assignment_id text NOT NULL,
    grant_id text NOT NULL UNIQUE,
    PRIMARY KEY (publisher_identity_id,assignment_id),
    FOREIGN KEY (publisher_identity_id,integration_id)
        REFERENCES control.integration_publishers(publisher_identity_id,integration_id),
    FOREIGN KEY (assignment_id,integration_id) REFERENCES control.integration_assignments(id,integration_id),
    FOREIGN KEY (grant_id,publisher_identity_id) REFERENCES control.publisher_grants(id,publisher_identity_id)
);

-- +goose StatementBegin
CREATE FUNCTION control.integration_publisher_environment(publisher text,scope_id text,at_time timestamptz)
RETURNS TABLE(environment_id text,valid_until timestamptz) LANGUAGE sql STABLE ROWS 1 AS $$
    SELECT a.environment_id,p.lease_expires_at
    FROM control.integration_publisher_scopes s
    JOIN control.integration_publishers p ON p.publisher_identity_id=s.publisher_identity_id
    JOIN control.integration_assignments a ON a.id=s.assignment_id AND a.revoked_at IS NULL
    JOIN control.integrations i ON i.id=a.integration_id AND i.installation_id IS NOT NULL AND i.removed_at IS NULL
    JOIN control.deployments e ON e.id=a.environment_id AND e.deleted_at IS NULL
    JOIN control.publisher_identity_keys k ON k.id=p.key_id AND k.retired_at IS NULL
    WHERE s.grant_id=scope_id AND s.publisher_identity_id=publisher AND p.lease_expires_at>at_time
      AND ((i.compute<>'microvm' AND p.activation_id IS NULL) OR
           (i.compute='microvm' AND EXISTS(SELECT 1 FROM control.microvm_activations v
              WHERE v.id=p.activation_id AND v.assignment_id=a.id AND v.microvm_id=p.compute_id
              AND v.draining_at IS NULL AND v.terminated_at IS NULL AND v.launch_before+interval '8 hours'>at_time)))
$$;
-- +goose StatementEnd

-- all serving versions call this function. an assigned service accepts only
-- its current integration, even if an older writer issued an exact grant.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION control.publisher_service_permission(selected_publisher_id text,selected_grant_id text,selected_service_id text,at_time timestamptz)
RETURNS TABLE(expires_at timestamptz) LANGUAGE plpgsql STABLE ROWS 1 AS $$
DECLARE binding record;
BEGIN
    SELECT grant_record.kind AS grant_kind,grant_record.service_id AS granted_service_id,
        grant_record.protocols AS granted_protocols,
        grant_record.domain_id AS granted_domain_id,grant_record.namespace,grant_record.namespace_scope,
        grant_record.membership_id,publisher.ownership,publisher.owner_membership_id,
        service.team_id,service.domain_id,service.certificate_hostname,service.ephemeral,service.protocol,
        team.kind AS team_kind,team.display_name AS team_name,
        assignment.environment_id,process.publisher_identity_id AS integration_publisher,process.activation_id,
        LEAST(grant_record.expires_at,service.expires_at,trial.ready_deadline) AS deadline
    INTO binding
    FROM control.publisher_identities publisher
    JOIN control.publisher_grants grant_record ON grant_record.publisher_identity_id=publisher.id
    JOIN control.services service ON service.id=selected_service_id
        AND service.team_id IS NOT DISTINCT FROM publisher.team_id
        AND service.guest_id IS NOT DISTINCT FROM publisher.guest_id
        AND grant_record.team_id IS NOT DISTINCT FROM service.team_id
        AND grant_record.guest_id IS NOT DISTINCT FROM service.guest_id
    LEFT JOIN control.applied_project_services b ON b.service_id=service.id
    LEFT JOIN control.integration_assignments assignment ON assignment.environment_id=b.deployment_id AND assignment.revoked_at IS NULL
    LEFT JOIN control.integration_publishers process ON process.publisher_identity_id=publisher.id
    LEFT JOIN control.teams team ON team.id=service.team_id AND team.deleted_at IS NULL
    LEFT JOIN control.guest_trials trial ON trial.id=service.guest_id
    WHERE publisher.id=selected_publisher_id AND grant_record.id=selected_grant_id
    AND control.active_publisher(publisher.id,at_time)
    AND ((publisher.kind<>'guest' AND team.id IS NOT NULL AND service.guest_id IS NULL)
        OR (publisher.kind='guest' AND publisher.ownership='guest' AND publisher.team_id IS NULL
            AND trial.ended_at IS NULL AND trial.expires_at>at_time AND trial.used_ready_ns<1200000000000
            AND (trial.ready_deadline IS NULL OR trial.ready_deadline>at_time)
            AND service.domain_id=trial.domain_id AND service.ingress_pool_id=trial.ingress_pool_id
            AND service.expires_at=trial.expires_at AND grant_record.expires_at=trial.expires_at
            AND grant_record.kind='service' AND grant_record.service_id=service.id))
    AND grant_record.revoked_at IS NULL AND (grant_record.expires_at IS NULL OR grant_record.expires_at>at_time)
    AND service.enabled AND service.deleted_at IS NULL AND (service.expires_at IS NULL OR service.expires_at>at_time)
    AND (service.domain_id IS NULL OR EXISTS(SELECT 1 FROM control.domains domain
        WHERE domain.id=service.domain_id AND domain.state='ready' AND domain.released_at IS NULL
        AND (domain.kind='managed' OR domain.team_id=service.team_id)));
    IF NOT FOUND THEN RETURN; END IF;

    IF binding.environment_id IS NOT NULL OR binding.integration_publisher IS NOT NULL THEN
        RETURN QUERY SELECT LEAST(binding.deadline,scope.valid_until)
        FROM control.integration_publisher_environment(selected_publisher_id,selected_grant_id,at_time) scope
        WHERE scope.environment_id=binding.environment_id AND binding.ownership='team'
          AND (binding.activation_id IS NULL OR EXISTS(SELECT 1 FROM control.microvm_service_demand demand
               WHERE demand.service_id=selected_service_id AND demand.activation_id=binding.activation_id));
    ELSIF binding.grant_kind='service' THEN
        RETURN QUERY SELECT binding.deadline
        WHERE binding.granted_service_id=selected_service_id
            AND binding.protocol=ANY(binding.granted_protocols)
            AND NOT EXISTS(SELECT 1 FROM control.publisher_namespace_allocations allocation WHERE allocation.service_id=selected_service_id);
    ELSIF binding.grant_kind='namespace' THEN
        RETURN QUERY SELECT binding.deadline
        WHERE binding.protocol='http' AND binding.domain_id=binding.granted_domain_id
            AND (EXISTS(SELECT 1 FROM control.opaque_service_hosts preview
                JOIN control.service_endpoints endpoint ON endpoint.service_id=preview.service_id
                    AND endpoint.hostname=preview.hostname AND endpoint.retired_at IS NULL
                    AND endpoint.domain_id=binding.granted_domain_id
                WHERE preview.service_id=selected_service_id AND preview.grant_id=selected_grant_id
                    AND preview.hostname=binding.certificate_hostname AND preview.parent=binding.namespace)
            OR binding.ephemeral AND EXISTS(SELECT 1 FROM control.publisher_namespace_allocations allocation
                JOIN control.service_endpoints endpoint ON endpoint.service_id=allocation.service_id
                    AND endpoint.hostname=binding.certificate_hostname AND endpoint.retired_at IS NULL
                    AND endpoint.domain_id=binding.granted_domain_id AND endpoint.namespace=binding.namespace
                JOIN control.domains domain ON domain.id=endpoint.domain_id
                WHERE allocation.service_id=selected_service_id AND allocation.publisher_identity_id=selected_publisher_id
                    AND allocation.publisher_grant_id=selected_grant_id AND allocation.deployment_id IS NULL
                    AND endpoint.deployment_id IS NULL AND endpoint.local_source_key=''
                    AND ((binding.namespace_scope='shared' AND binding.team_kind='personal' AND domain.kind='custom'
                        AND binding.namespace=domain.canonical_domain)
                    OR (binding.namespace_scope='member' AND EXISTS(
                        SELECT 1 FROM control.team_memberships member
                            JOIN control.member_slug_reservations reservation ON reservation.id=member.slug_reservation_id AND reservation.state<>'released'
                            WHERE member.id=binding.membership_id
                            AND member.team_id=binding.team_id AND control.active_membership(member.id,at_time)
                            AND (binding.ownership<>'member' OR binding.owner_membership_id=member.id)
                            AND binding.namespace=CASE WHEN domain.kind='custom' THEN reservation.member_slug||'.'||domain.canonical_domain
                                WHEN binding.team_kind='personal' THEN (SELECT managed_label FROM control.teams WHERE id=binding.team_id)||'.'||domain.canonical_domain
                                ELSE reservation.member_slug||'.'||(SELECT managed_label FROM control.teams WHERE id=binding.team_id)||'.'||domain.canonical_domain END)))));
    ELSIF binding.grant_kind='deployment_credential' THEN
        RETURN QUERY SELECT binding.deadline
        WHERE binding.ownership='team' AND binding.protocol='http'
            AND ((binding.ephemeral AND EXISTS(SELECT 1 FROM control.publisher_namespace_allocations allocation
                JOIN control.deployment_management_grants approval ON approval.grant_id=allocation.publisher_grant_id
                JOIN control.applied_projects project ON project.team_id=approval.team_id AND project.project_key=approval.project_key
                JOIN control.deployments deployment ON deployment.id=allocation.deployment_id
                    AND deployment.team_id=approval.team_id AND deployment.project_key=approval.project_key AND deployment.deleted_at IS NULL
                JOIN control.service_namespace_claims claim ON claim.deployment_id=deployment.id AND claim.namespace=deployment.namespace
                    AND claim.domain_id=deployment.domain_id AND claim.retired_at IS NULL
                JOIN control.service_endpoints endpoint ON endpoint.service_id=selected_service_id AND endpoint.hostname=binding.certificate_hostname
                    AND endpoint.deployment_id=deployment.id AND endpoint.namespace=claim.namespace AND endpoint.domain_id=claim.domain_id AND endpoint.retired_at IS NULL
                WHERE allocation.service_id=selected_service_id AND allocation.publisher_identity_id=selected_publisher_id
                    AND allocation.publisher_grant_id=selected_grant_id AND approval.team_id=binding.team_id
                    AND binding.domain_id=deployment.domain_id
                    AND (approval.temporary_publication='anonymous' OR approval.temporary_publication='restricted' AND allocation.required_temporary_approval='restricted')
                    AND (approval.all_deployments OR EXISTS(SELECT 1 FROM control.deployment_management_deployments allowed
                        WHERE allowed.grant_id=approval.grant_id AND allowed.deployment_id=deployment.id))))
        OR (control.deployment_credential_available(selected_grant_id)
            AND EXISTS(SELECT 1 FROM control.deployment_management_grants approval
                JOIN control.applied_projects project ON project.team_id=approval.team_id AND project.project_key=approval.project_key
                JOIN control.deployment_management_services selected ON selected.grant_id=approval.grant_id
                    AND selected.capability='publish' AND selected.revoked_at IS NULL AND selected.protocol=binding.protocol
                JOIN control.project_services declaration ON declaration.team_id=approval.team_id
                    AND declaration.project_key=approval.project_key AND declaration.name=selected.service AND declaration.protocol=selected.protocol
                JOIN control.applied_project_services realized ON realized.team_id=approval.team_id
                    AND realized.project_key=approval.project_key AND realized.service=selected.service AND realized.service_id=selected_service_id
                JOIN control.deployments deployment ON deployment.id=realized.deployment_id AND deployment.team_id=approval.team_id
                    AND deployment.project_key=approval.project_key AND deployment.deleted_at IS NULL
                WHERE approval.grant_id=selected_grant_id AND approval.team_id=binding.team_id
                AND (approval.all_deployments OR EXISTS(SELECT 1 FROM control.deployment_management_deployments allowed
                    WHERE allowed.grant_id=approval.grant_id AND allowed.deployment_id=deployment.id)))));
    END IF;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
DECLARE
    writer record;
    grantee_name text;
BEGIN
    FOR writer IN SELECT DISTINCT acl.grantee FROM pg_class relation,
        LATERAL aclexplode(relation.relacl) acl
        WHERE relation.oid='control.applied_projects'::regclass
          AND acl.privilege_type='UPDATE' AND acl.grantee<>relation.relowner
    LOOP
        grantee_name := CASE WHEN writer.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(writer.grantee)) END;
        EXECUTE format('REVOKE ALL ON control.integrations,control.integration_users,control.integration_installations,
            control.integration_assignments,control.microvm_activations,control.microvm_service_demand FROM %s',grantee_name);
        EXECUTE format('GRANT SELECT,INSERT ON control.integrations,control.integration_users,control.integration_installations,
            control.integration_assignments,control.microvm_activations,control.microvm_service_demand TO %s',grantee_name);
        EXECUTE format('GRANT UPDATE(name,installation_id,resource_id,approved_by,approved_at,removed_at) ON control.integrations TO %s',grantee_name);
        EXECUTE format('GRANT UPDATE(granted_by,granted_at,revoked_at) ON control.integration_users TO %s',grantee_name);
        EXECUTE format('GRANT UPDATE(revoked_at) ON control.integration_assignments TO %s',grantee_name);
        EXECUTE format('GRANT UPDATE(microvm_id,draining_at,terminated_at,next_action_at) ON control.microvm_activations TO %s',grantee_name);
        EXECUTE format('GRANT UPDATE(activation_id,requested_at) ON control.microvm_service_demand TO %s',grantee_name);
        EXECUTE format('REVOKE ALL ON control.integration_publishers,control.integration_publisher_scopes FROM %s',grantee_name);
        EXECUTE format('GRANT SELECT,INSERT ON control.integration_publishers,control.integration_publisher_scopes TO %s',grantee_name);
        EXECUTE format('GRANT UPDATE(verified_at,lease_expires_at) ON control.integration_publishers TO %s',grantee_name);
        EXECUTE format('GRANT EXECUTE ON FUNCTION control.integration_publisher_environment(text,text,timestamptz) TO %s',grantee_name);
    END LOOP;
END;
$$;
-- +goose StatementEnd
