-- name: HostedAdoptionSnapshot :one
-- account ownership and ready-run timestamps are control facts, not anonymous
-- client claims. exclude guests and the operator's exact internal scopes.
WITH clock AS (
    SELECT sqlc.arg(observed_at)::timestamptz observed_at,
        (sqlc.arg(observed_at)::timestamptz AT TIME ZONE 'UTC')::date today
), activity AS (
    SELECT person.subject, GREATEST(run.ready_at,
        LEAST(COALESCE(run.closed_at, clock.observed_at),
            run.publisher_expires_at, run.serving_until, clock.observed_at)) last_active_at
    FROM control.service_runs run
    JOIN control.services service ON service.id=run.service_id
    JOIN control.identities person ON person.id=service.created_by_identity_id
    CROSS JOIN clock
    WHERE person.kind='oidc' AND person.issuer=sqlc.arg(issuer)
        AND run.ready_at IS NOT NULL AND run.ready_at<=clock.observed_at
        AND NOT person.subject=ANY(COALESCE(sqlc.arg(excluded_subjects)::text[], '{}'))
        AND NOT service.team_id=ANY(COALESCE(sqlc.arg(excluded_teams)::text[], '{}'))
        AND NOT run.publisher_identity_id=ANY(COALESCE(sqlc.arg(excluded_publishers)::text[], '{}'))
)
SELECT count(DISTINCT subject) FILTER (WHERE last_active_at >= clock.today::timestamp AT TIME ZONE 'UTC')::bigint AS today_count,
    count(DISTINCT subject) FILTER (WHERE last_active_at >= (clock.today-6)::timestamp AT TIME ZONE 'UTC')::bigint AS week_count,
    count(DISTINCT subject) FILTER (WHERE last_active_at >= (clock.today-29)::timestamp AT TIME ZONE 'UTC')::bigint AS month_count
FROM clock LEFT JOIN activity ON true;
