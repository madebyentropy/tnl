-- name: ConfigureIngressCertificate :one
INSERT INTO control.ingress_certificates(origin,ingress_pool_id,hostname,managed,created_at,updated_at)
VALUES(sqlc.arg(origin),sqlc.arg(ingress_pool_id),sqlc.arg(hostname),sqlc.arg(managed),sqlc.arg(now),sqlc.arg(now))
ON CONFLICT(origin) DO UPDATE SET enabled=true,managed=EXCLUDED.managed,
    updated_at=GREATEST(control.ingress_certificates.updated_at,EXCLUDED.updated_at)
WHERE control.ingress_certificates.ingress_pool_id=EXCLUDED.ingress_pool_id
  AND control.ingress_certificates.hostname=EXCLUDED.hostname
RETURNING *;

-- name: LockIngressCertificate :one
SELECT * FROM control.ingress_certificates WHERE origin=sqlc.arg(origin) FOR UPDATE;

-- name: GetIngressCertificateScope :one
SELECT ingress_pool_id FROM control.ingress_certificates WHERE origin=sqlc.arg(origin);

-- name: ClaimIngressCertificate :one
SELECT c.* FROM control.ingress_certificates c
WHERE c.enabled AND c.managed
  AND (c.certificate_pem IS NULL OR c.renew_at<=sqlc.arg(now))
  AND NOT EXISTS(SELECT 1 FROM control.ingress_certificate_orders o WHERE o.origin=c.origin
      AND (o.state NOT IN ('complete','failed') OR (o.state='failed' AND o.updated_at>sqlc.arg(retry_after))))
ORDER BY c.not_after NULLS FIRST,c.origin FOR UPDATE SKIP LOCKED LIMIT 1;

-- name: InsertIngressCertificateOrder :exec
INSERT INTO control.ingress_certificate_orders (
    id,origin,account_id,tls_server_name,private_key_ciphertext,private_key_storage_key_id,
    csr_der,csr_digest,state,available_at,created_at,updated_at
) VALUES (
    sqlc.arg(id),sqlc.arg(origin),sqlc.arg(account_id),sqlc.arg(tls_server_name),
    sqlc.arg(private_key_ciphertext),sqlc.arg(private_key_storage_key_id),sqlc.arg(csr_der),sqlc.arg(csr_digest),
    'pending',sqlc.arg(created_at),sqlc.arg(created_at),sqlc.arg(created_at)
);

-- name: ClaimIngressCertificateOrder :one
WITH candidate AS (
  SELECT orders.id FROM control.ingress_certificate_orders orders
  LEFT JOIN control.infrastructure_certificate_progress progress ON progress.ingress_order_id=orders.id
  WHERE orders.state NOT IN ('complete','failed')
    AND (progress.protocol IS NULL OR progress.protocol=2)
    AND coalesce(progress.available_at,orders.available_at)<=sqlc.arg(now) AND (work_owner IS NULL OR work_expires_at<=sqlc.arg(now))
  ORDER BY coalesce(progress.available_at,orders.available_at),orders.id FOR UPDATE OF orders SKIP LOCKED LIMIT 1
)
UPDATE control.ingress_certificate_orders o SET work_owner=sqlc.arg(work_owner),
    work_epoch=o.work_epoch+1,work_expires_at=sqlc.arg(work_expires_at),
    attempts=o.attempts+1,updated_at=GREATEST(o.updated_at,sqlc.arg(now))
FROM candidate WHERE o.id=candidate.id RETURNING o.*;

-- name: SaveIngressCertificateOrder :one
UPDATE control.ingress_certificate_orders
SET state=sqlc.arg(state),order_revision=order_revision+1,
    order_url=sqlc.narg(order_url),finalize_url=sqlc.narg(finalize_url),
    certificate_url=sqlc.narg(certificate_url),authorization_url=sqlc.narg(authorization_url),
    authorization_expires_at=sqlc.narg(authorization_expires_at),
    challenge_url=sqlc.narg(challenge_url),challenge_token=sqlc.narg(challenge_token),
    challenge_digest=sqlc.narg(challenge_digest),presentation_reference=sqlc.narg(presentation_reference),
    certificate_pem=sqlc.narg(certificate_pem),not_before=sqlc.narg(not_before),
    not_after=sqlc.narg(not_after),renew_at=sqlc.narg(renew_at),
    available_at='infinity',last_error=sqlc.narg(last_error),
    updated_at=sqlc.arg(now),work_owner=NULL,work_expires_at=NULL
WHERE id=sqlc.arg(id) AND work_owner=sqlc.arg(work_owner) AND work_epoch=sqlc.arg(work_epoch)
    AND work_expires_at>GREATEST(sqlc.arg(now),clock_timestamp())
    AND order_revision=sqlc.arg(expected_order_revision)
    AND origin=sqlc.arg(origin) AND tls_server_name=sqlc.arg(tls_server_name)
    AND csr_digest=sqlc.arg(csr_digest)
RETURNING *;

-- name: InstallIngressCertificate :one
UPDATE control.ingress_certificates SET certificate_pem=sqlc.arg(certificate_pem),
    private_key_ciphertext=sqlc.arg(private_key_ciphertext),private_key_storage_key_id=sqlc.arg(private_key_storage_key_id),
    not_after=sqlc.arg(not_after),renew_at=sqlc.arg(renew_at),updated_at=GREATEST(updated_at,sqlc.arg(now))
WHERE origin=sqlc.arg(origin) AND hostname=sqlc.arg(hostname) AND enabled AND managed
RETURNING origin;

-- name: GetIngressCertificate :one
SELECT c.* FROM control.ingress_certificates c
JOIN control.ingress_leases l ON l.ingress_pool_id=c.ingress_pool_id
WHERE c.origin=sqlc.arg(origin) AND c.enabled AND c.not_after>clock_timestamp()
  AND l.ingress_id=sqlc.arg(ingress_id) AND l.ingress_run_id=sqlc.arg(ingress_run_id)
  AND l.ingress_lease_revision=sqlc.arg(ingress_lease_revision)
  AND l.lease_expires_at>clock_timestamp() AND NOT l.draining;

-- name: ReadIngressCertificateChallenge :one
SELECT * FROM control.ingress_certificate_orders WHERE id=sqlc.arg(id);

-- name: ListIngressCertificateChallenges :many
SELECT challenge_digest,state FROM control.ingress_certificate_orders
WHERE origin=sqlc.arg(origin) AND challenge_digest IS NOT NULL ORDER BY id;

-- name: RotateIngressCertificateKey :exec
UPDATE control.ingress_certificates SET private_key_ciphertext=sqlc.arg(ciphertext),private_key_storage_key_id=sqlc.arg(key_id)
WHERE origin=sqlc.arg(origin) AND private_key_ciphertext=sqlc.arg(previous_ciphertext);

-- name: RotateIngressOrderKey :exec
UPDATE control.ingress_certificate_orders SET private_key_ciphertext=sqlc.arg(ciphertext),private_key_storage_key_id=sqlc.arg(key_id)
WHERE id=sqlc.arg(id) AND private_key_ciphertext=sqlc.arg(previous_ciphertext);
