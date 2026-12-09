-- +goose NO TRANSACTION
-- +goose Up
SET lock_timeout = '2s';

-- a CA may return the same pending order and challenge to later local orders.
-- keep local ownership and history; the remote URL is unique only within one
-- local order. build the replacement without blocking serving writers.
-- +goose StatementBegin
DO $$
BEGIN
    -- a canceled concurrent build can leave this migration's index invalid.
    -- the old global constraint remains in place until the atomic cutover.
    IF EXISTS (SELECT 1 FROM pg_index
        WHERE indexrelid=to_regclass('control.acme_authorizations_order_challenge_key')
          AND NOT indisvalid) THEN
        DROP INDEX control.acme_authorizations_order_challenge_key;
    END IF;
END;
$$;
-- +goose StatementEnd

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS acme_authorizations_order_challenge_key
    ON control.acme_authorizations(order_id,challenge_url);

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
        WHERE conrelid='control.acme_authorizations'::regclass
          AND conname='acme_authorizations_order_challenge_key') THEN
        ALTER TABLE control.acme_authorizations ADD CONSTRAINT acme_authorizations_order_challenge_key
            UNIQUE USING INDEX acme_authorizations_order_challenge_key;
    END IF;
    ALTER TABLE control.acme_authorizations DROP CONSTRAINT IF EXISTS acme_authorizations_challenge_url_key;
END;
$$;
-- +goose StatementEnd

RESET lock_timeout;
