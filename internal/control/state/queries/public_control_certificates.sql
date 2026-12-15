-- name: PublicControlCertificate :one
SELECT * FROM control.public_control_certificates WHERE hostname=sqlc.arg(hostname);

-- name: PreparePublicControlCertificate :execrows
INSERT INTO control.public_control_certificates AS c
    (hostname,order_id,account_id,ciphertext,storage_key_id,available_at)
VALUES (sqlc.arg(hostname),sqlc.arg(order_id),sqlc.arg(account_id),sqlc.arg(ciphertext),
    sqlc.arg(storage_key_id),sqlc.arg(now))
ON CONFLICT(hostname) DO UPDATE SET order_id=EXCLUDED.order_id,account_id=EXCLUDED.account_id,
    ciphertext=EXCLUDED.ciphertext,storage_key_id=EXCLUDED.storage_key_id,finished=false,
    available_at=EXCLUDED.available_at,work_epoch=0
WHERE c.finished AND c.available_at<=sqlc.arg(now) AND c.order_id=sqlc.arg(previous_order_id);

-- name: ClaimPublicControlCertificate :one
UPDATE control.public_control_certificates
SET work_owner=sqlc.arg(work_owner),work_epoch=work_epoch+1,work_expires_at=sqlc.arg(work_expires_at)
WHERE hostname=sqlc.arg(hostname) AND NOT finished AND available_at<=sqlc.arg(now)
    AND (work_owner IS NULL OR work_expires_at<=sqlc.arg(now))
RETURNING *;

-- name: SavePublicControlCertificate :execrows
UPDATE control.public_control_certificates
SET ciphertext=sqlc.arg(ciphertext),storage_key_id=sqlc.arg(storage_key_id),
    finished=sqlc.arg(finished),available_at=sqlc.arg(available_at),work_owner=NULL,work_expires_at=NULL
WHERE hostname=sqlc.arg(hostname) AND order_id=sqlc.arg(order_id) AND work_owner=sqlc.arg(work_owner)
    AND work_epoch=sqlc.arg(work_epoch) AND work_expires_at>GREATEST(sqlc.arg(now),clock_timestamp());
