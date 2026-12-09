-- name: GetDNSChallengeSubject :one
SELECT orders.service_id,orders.service_run_id,orders.service_run_number
FROM control.acme_orders AS orders
JOIN control.acme_authorizations AS authorizations ON authorizations.order_id = orders.id
WHERE authorizations.id = sqlc.arg(authorization_id)
  AND authorizations.challenge_type = 'dns-01'
  AND orders.service_id = sqlc.arg(owner_id);

-- name: ListDNSChallengePresentations :many
SELECT challenge_digest, state
FROM control.acme_authorizations
WHERE challenge_type = 'dns-01'
  AND CASE
      WHEN left(identifier, 2) = '*.' THEN substring(identifier FROM 3)
      ELSE identifier
  END = sqlc.arg(base_identifier)
ORDER BY id;

-- name: GetDNSChallengeChange :one
SELECT changes.desired_digest, changes.change_id,
    coalesce(cache.desired_digest=changes.desired_digest,false)::boolean AS cache_prepared
FROM control.dns_challenge_changes changes
LEFT JOIN control.dns_challenge_cache cache USING(zone_id,record_name)
WHERE changes.zone_id = sqlc.arg(zone_id) AND changes.record_name = sqlc.arg(record_name);

-- name: UpsertDNSChallengeChange :exec
INSERT INTO control.dns_challenge_changes (zone_id, record_name, desired_digest, change_id, updated_at)
VALUES (sqlc.arg(zone_id), sqlc.arg(record_name), sqlc.arg(desired_digest), sqlc.arg(change_id), sqlc.arg(updated_at))
ON CONFLICT (zone_id, record_name) DO UPDATE SET
    desired_digest = excluded.desired_digest,
    change_id = excluded.change_id,
    updated_at = excluded.updated_at;

-- name: PrepareDNSChallengeCache :one
INSERT INTO control.dns_challenge_cache(zone_id,record_name,desired_digest,cache_seconds)
VALUES(sqlc.arg(zone_id),sqlc.arg(record_name),sqlc.arg(desired_digest),sqlc.arg(cache_seconds))
ON CONFLICT(zone_id,record_name) DO UPDATE SET
    cache_seconds=GREATEST(control.dns_challenge_cache.cache_seconds,excluded.cache_seconds),
    desired_digest=excluded.desired_digest,
    change_id=CASE WHEN control.dns_challenge_cache.desired_digest=excluded.desired_digest
        AND control.dns_challenge_cache.cache_seconds>=excluded.cache_seconds THEN control.dns_challenge_cache.change_id END,
    ready_at=CASE WHEN control.dns_challenge_cache.desired_digest=excluded.desired_digest
        AND control.dns_challenge_cache.cache_seconds>=excluded.cache_seconds THEN control.dns_challenge_cache.ready_at END
RETURNING *;

-- name: ConfirmDNSChallengeCache :one
UPDATE control.dns_challenge_cache SET
    ready_at=CASE WHEN change_id=sqlc.arg(change_id) THEN ready_at
        ELSE sqlc.arg(confirmed_at)::timestamptz + cache_seconds * interval '1 second' END,
    change_id=sqlc.arg(change_id)
WHERE zone_id=sqlc.arg(zone_id) AND record_name=sqlc.arg(record_name) AND desired_digest=sqlc.arg(desired_digest)
RETURNING ready_at;
