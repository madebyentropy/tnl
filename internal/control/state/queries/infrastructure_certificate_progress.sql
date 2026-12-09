-- name: AdoptInfrastructureCertificateOrder :exec
INSERT INTO control.infrastructure_certificate_progress(order_id,relay_order_id,ingress_order_id,available_at)
VALUES(sqlc.arg(order_id),sqlc.narg(relay_order_id),sqlc.narg(ingress_order_id),sqlc.arg(available_at))
ON CONFLICT(order_id) DO NOTHING;

-- name: GetInfrastructureCertificateProgress :one
SELECT protocol,available_at,authorizations FROM control.infrastructure_certificate_progress WHERE order_id=sqlc.arg(order_id);

-- name: SaveInfrastructureCertificateProgress :one
UPDATE control.infrastructure_certificate_progress
SET available_at=sqlc.arg(available_at),authorizations=sqlc.arg(authorizations)
WHERE order_id=sqlc.arg(order_id) AND protocol=2
RETURNING order_id;

-- name: ParkRelayCertificateOrder :one
UPDATE control.relay_certificate_orders SET available_at='infinity'
WHERE id=sqlc.arg(order_id) AND work_owner=sqlc.arg(work_owner) AND work_epoch=sqlc.arg(work_epoch)
    AND work_expires_at>clock_timestamp()
RETURNING id;

-- name: ParkIngressCertificateOrder :one
UPDATE control.ingress_certificate_orders SET available_at='infinity'
WHERE id=sqlc.arg(order_id) AND work_owner=sqlc.arg(work_owner) AND work_epoch=sqlc.arg(work_epoch)
    AND work_expires_at>clock_timestamp()
RETURNING id;

-- name: ListInfrastructureCertificatePresentations :many
SELECT p.authorizations,o.state FROM control.infrastructure_certificate_progress p
JOIN control.relay_certificate_orders o ON o.id=p.relay_order_id
WHERE o.tls_server_name=sqlc.arg(hostname)
UNION ALL
SELECT p.authorizations,o.state FROM control.infrastructure_certificate_progress p
JOIN control.ingress_certificate_orders o ON o.id=p.ingress_order_id
WHERE o.tls_server_name=sqlc.arg(hostname);
