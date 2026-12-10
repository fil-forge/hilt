package migrations_test

import (
	"context"
	"database/sql"
	"runtime"
	"testing"

	"github.com/fil-forge/hilt/internal/testutil"
	"github.com/fil-forge/hilt/pkg/migrations"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// accessKeyIAMVersion is the migration that splits the access-key name
// uniqueness by principal (00008_access_key_iam.sql).
const accessKeyIAMVersion = 8

// wrapKeyKEMVersion is the migration that adds the wrap key's type
// (00014_wrap_key_kem.sql).
const wrapKeyKEMVersion = 14

// upTo starts a Postgres container and migrates it to version.
func upTo(t *testing.T, version int64) *sql.DB {
	t.Helper()
	if testutil.IsRunningInCI(t) && runtime.GOOS == "linux" {
		if !testutil.IsDockerAvailable(t) {
			t.Fatalf("docker is expected in CI linux testing environments, but wasn't found")
		}
	}
	if !testutil.IsDockerAvailable(t) {
		t.SkipNow()
	}

	pool := testutil.CreateUnmigratedPostgres(t)
	db := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, migrations.UpTo(t.Context(), db, version, zap.NewNop()))
	return db
}

// upToAccessKeyIAM starts a Postgres container, migrates it to
// accessKeyIAMVersion, and seeds a provider, a tenant and two principals.
func upToAccessKeyIAM(t *testing.T) *sql.DB {
	t.Helper()
	ctx := t.Context()
	db := upTo(t, accessKeyIAMVersion)

	exec(t, ctx, db, `INSERT INTO provider (id, region) VALUES ('did:key:provider', 'us-east-1')`)
	exec(t, ctx, db, `INSERT INTO tenant (id, external_id, provider_id, status)
		VALUES ('did:plc:tenant', 'tenant-1', 'did:key:provider', 'active')`)
	exec(t, ctx, db, `INSERT INTO principal (tenant_id, external_id) VALUES ('did:plc:tenant', 'alice'), ('did:plc:tenant', 'bob')`)
	return db
}

func exec(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) {
	t.Helper()
	_, err := db.ExecContext(ctx, query, args...)
	require.NoError(t, err)
}

func TestAccessKeyIAMDown(t *testing.T) {
	t.Run("refuses a tenant holding two keys of one name", func(t *testing.T) {
		ctx := t.Context()
		db := upToAccessKeyIAM(t)
		// Two principals of the same tenant each hold a key named "laptop" —
		// legal under this migration, unrepresentable before it.
		exec(t, ctx, db, `INSERT INTO access_key (id, tenant_id, name, principal_id)
			VALUES ('did:key:ak1', 'did:plc:tenant', 'laptop', 'alice'),
			       ('did:key:ak2', 'did:plc:tenant', 'laptop', 'bob')`)

		err := migrations.Down(ctx, db, zap.NewNop())
		require.Error(t, err)
		require.Contains(t, err.Error(), "access_key has duplicate (tenant_id, name): (did:plc:tenant, laptop)")
		require.Contains(t, err.Error(), "the pre-IAM schema cannot hold two keys of one tenant with the same name")

		// The rollback left the schema as it was: both keys are still there.
		var count int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_key`).Scan(&count))
		require.Equal(t, 2, count)
	})

	t.Run("rolls back when no tenant holds two keys of one name", func(t *testing.T) {
		ctx := t.Context()
		db := upToAccessKeyIAM(t)
		exec(t, ctx, db, `INSERT INTO access_key (id, tenant_id, name, principal_id)
			VALUES ('did:key:ak1', 'did:plc:tenant', 'laptop', 'alice'),
			       ('did:key:ak2', 'did:plc:tenant', 'desktop', 'bob')`)

		require.NoError(t, migrations.Down(ctx, db, zap.NewNop()))

		// The pre-IAM schema is back: no principal_id column, permissions NOT NULL
		// again (the two principal-bound rows were given empty sets), and the
		// tenant-wide unique constraint again refuses a second key of the same
		// name.
		var nullPerms int
		require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_key WHERE permissions IS NULL`).Scan(&nullPerms))
		require.Equal(t, 0, nullPerms)
		var exists bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'access_key' AND column_name = 'principal_id')`).Scan(&exists))
		require.False(t, exists)
		_, err := db.ExecContext(ctx, `INSERT INTO access_key (id, tenant_id, name, permissions)
			VALUES ('did:key:ak3', 'did:plc:tenant', 'laptop', '{}')`)
		require.ErrorContains(t, err, "access_key_tenant_id_name_key")
	})
}

func TestWrapKeyKEMDown(t *testing.T) {
	t.Run("refuses while a non-x25519 key exists", func(t *testing.T) {
		ctx := t.Context()
		db := upTo(t, wrapKeyKEMVersion)
		exec(t, ctx, db, `INSERT INTO wrap_key (tenant_id, version, kid, kem, status, vault_key)
			VALUES ('did:plc:a', 1, 'kid-a', 'x25519', 'active', '/tenant/did:plc:a/wrap/1'),
			       ('did:plc:b', 1, 'kid-b', 'mlkem1024-p384', 'active', '/tenant/did:plc:b/wrap/1')`)

		err := migrations.Down(ctx, db, zap.NewNop())
		require.ErrorContains(t, err, "wrap_key has non-x25519 keys at (tenant_id, version): (did:plc:b, 1)")

		// The rollback left the column and the hybrid row's type in place.
		var kem string
		require.NoError(t, db.QueryRowContext(ctx, `SELECT kem FROM wrap_key WHERE tenant_id = 'did:plc:b'`).Scan(&kem))
		require.Equal(t, "mlkem1024-p384", kem)
	})

	t.Run("drops the column when every key is x25519", func(t *testing.T) {
		ctx := t.Context()
		db := upTo(t, wrapKeyKEMVersion)
		exec(t, ctx, db, `INSERT INTO wrap_key (tenant_id, version, kid, status, vault_key)
			VALUES ('did:plc:a', 1, 'kid-a', 'active', '/tenant/did:plc:a/wrap/1')`)

		require.NoError(t, migrations.Down(ctx, db, zap.NewNop()))

		var exists bool
		require.NoError(t, db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'wrap_key' AND column_name = 'kem')`).Scan(&exists))
		require.False(t, exists)
	})
}
