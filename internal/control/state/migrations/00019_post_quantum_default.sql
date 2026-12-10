-- +goose Up
SET LOCAL lock_timeout = '2s';

-- existing policies and run snapshots remain unchanged. owners reapply declarations
-- during cutover; encrypted declarations retain explicit false exceptions.
ALTER TABLE control.services ALTER COLUMN require_post_quantum SET DEFAULT true;
