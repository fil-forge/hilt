-- +goose Up
-- +goose StatementBegin
-- kem names each wrap key's type: 'x25519' for the ECDH-ES keys minted before
-- the hybrid (every existing row), 'mlkem1024-p384' for the HPKE
-- MLKEM1024-P384 key new tenants get. It says how to decode the sealed private
-- half at vault_key and how the kid was derived.
ALTER TABLE wrap_key
    ADD COLUMN kem TEXT NOT NULL DEFAULT 'x25519'
    CHECK (kem IN ('x25519', 'mlkem1024-p384'));
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Without kem every row reads as X25519, so a hybrid key would come back from
-- a later Up mislabelled. Refuse with the affected rows instead.
DO $$
DECLARE
    hybrid TEXT;
BEGIN
    SELECT string_agg(format('(%s, %s)', tenant_id, version), ', ' ORDER BY tenant_id, version)
        INTO hybrid
        FROM wrap_key
        WHERE kem <> 'x25519';
    IF hybrid IS NOT NULL THEN
        RAISE EXCEPTION 'wrap_key has non-x25519 keys at (tenant_id, version): %; the schema before kem cannot tell them from X25519 keys', hybrid;
    END IF;
END
$$;
ALTER TABLE wrap_key DROP COLUMN IF EXISTS kem;
-- +goose StatementEnd
