-- +goose Up
-- +goose StatementBegin
-- The bytes a bucket has stored and removed over its life, as of one hour,
-- as the gateway serving it reported them: the sizes S3 lists for its
-- versions and its uploads' parts, whatever Forge holds for them. It mirrors
-- object_usage: each total only grows, a row keeps the largest of each
-- reported for its hour, and the bytes the bucket held at an instant are
-- added less removed in the latest hour before it.
CREATE TABLE storage_usage (
    bucket_id   TEXT        NOT NULL, -- DID; no foreign key, the bucket may be deleted
    hour        TIMESTAMPTZ NOT NULL, -- start of the hour
    provider_id TEXT        NOT NULL REFERENCES provider(id) ON DELETE RESTRICT, -- DID
    tenant_id   TEXT        NOT NULL REFERENCES tenant(id) ON DELETE CASCADE, -- DID
    added       BIGINT      NOT NULL CONSTRAINT storage_usage_added_valid CHECK (added >= 0),
    removed     BIGINT      NOT NULL CONSTRAINT storage_usage_removed_valid CHECK (removed >= 0),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bucket_id, hour)
);

CREATE INDEX storage_usage_tenant_idx ON storage_usage (tenant_id);
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS storage_usage;
-- +goose StatementEnd
