-- +goose Up
SET LOCAL lock_timeout = '5s';

-- an app process owns one immutable assignment. existing hosts, tasks and
-- VMs keep their configured targets and do not acquire app authority.
ALTER TABLE control.integration_publishers
    ADD COLUMN app_assignment_id text,
    ADD CONSTRAINT integration_app_assignment FOREIGN KEY (app_assignment_id,integration_id)
        REFERENCES control.integration_assignments(id,integration_id) NOT VALID;

-- the target itself stays encrypted. an older writer changing the desired
-- revision cannot carry an app authorization over to a new socket target.
ALTER TABLE control.applied_project_services ADD COLUMN app_revision bigint;

-- check the process and the binding together wherever control checks a run,
-- including older serving processes and certificate workers.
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
        team.kind AS team_kind,team.display_name AS team_name,team.managed_label AS team_label,
        assignment.environment_id,process.publisher_identity_id AS integration_publisher,process.activation_id,
        process.app_assignment_id,
        CASE WHEN b.app_revision=b.desired_revision AND service.protocol='http' THEN assignment.id END AS required_app_assignment,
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
          AND binding.app_assignment_id IS NOT DISTINCT FROM binding.required_app_assignment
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
                            -- the grant pins the exact namespace issued in simple or generated mode.
                            AND CASE WHEN domain.kind='custom' THEN binding.namespace=reservation.member_slug||'.'||domain.canonical_domain
                                WHEN binding.team_kind='personal' THEN binding.namespace IN (
                                    binding.team_name||'.'||domain.canonical_domain,binding.team_label||'.'||domain.canonical_domain)
                                ELSE binding.namespace IN (
                                    reservation.member_slug||'.'||binding.team_name||'.'||domain.canonical_domain,
                                    reservation.member_slug||'.'||binding.team_label||'.'||domain.canonical_domain) END)))));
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
