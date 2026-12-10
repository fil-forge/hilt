package wrapkey_test

import (
	"fmt"
	"testing"

	"github.com/fil-forge/hilt/internal/testutil"
	"github.com/fil-forge/hilt/pkg/store"
	"github.com/fil-forge/hilt/pkg/store/wrapkey"
	wrapkeypostgres "github.com/fil-forge/hilt/pkg/store/wrapkey/postgres"
	"github.com/fil-forge/ucantone/did"
	"github.com/stretchr/testify/require"
)

func makeStore(t *testing.T) wrapkey.Store {
	return wrapkeypostgres.New(testutil.PostgresOrSkip(t))
}

// dummyKID builds a unique, stable stand-in kid for a (tenant, version) in
// tests. Real kids are derived from the public key (see wrapkey.Record.KID);
// the store only cares that it is a unique string.
func dummyKID(tenant did.DID, version int) string {
	return fmt.Sprintf("z6LSkid-%s-%d", tenant.String(), version)
}

// randomInput builds an active v1 wrap-key record for a fresh tenant.
func randomInput(t *testing.T) wrapkey.Input {
	t.Helper()
	tenant := testutil.RandomDID(t)
	return wrapkey.Input{
		Tenant:   tenant,
		Version:  1,
		KID:      dummyKID(tenant, 1),
		KEM:      wrapkey.X25519,
		Epoch:    0,
		VaultKey: wrapkey.VaultKey(tenant, 1),
	}
}

func TestWrapKeyStore(t *testing.T) {
	s := makeStore(t)

	t.Run("adds and retrieves an active key", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))

		got, err := s.Get(t.Context(), rec.Tenant)
		require.NoError(t, err)
		require.Equal(t, rec.Tenant, got.Tenant)
		require.Equal(t, 1, got.Version)
		require.Equal(t, rec.KID, got.KID)
		require.Equal(t, wrapkey.Active, got.Status)
		require.Equal(t, rec.VaultKey, got.VaultKey)
		require.False(t, got.CreatedAt.IsZero())
		require.True(t, got.ArchivedAt.IsZero())
	})

	t.Run("stores the key type and requires one", func(t *testing.T) {
		legacy := randomInput(t)
		require.NoError(t, s.Add(t.Context(), legacy))
		got, err := s.Get(t.Context(), legacy.Tenant)
		require.NoError(t, err)
		require.Equal(t, wrapkey.X25519, got.KEM)

		hybrid := randomInput(t)
		hybrid.KEM = wrapkey.MLKEM1024P384
		require.NoError(t, s.Add(t.Context(), hybrid))
		got, err = s.GetByKID(t.Context(), hybrid.KID)
		require.NoError(t, err)
		require.Equal(t, wrapkey.MLKEM1024P384, got.KEM)

		unknown := randomInput(t)
		unknown.KEM = "rsa"
		require.Error(t, s.Add(t.Context(), unknown))

		untyped := randomInput(t)
		untyped.KEM = ""
		require.Error(t, s.Add(t.Context(), untyped))
		_, err = s.Get(t.Context(), untyped.Tenant)
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("Get returns a specific version", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))

		got, err := s.GetVersion(t.Context(), rec.Tenant, 1)
		require.NoError(t, err)
		require.Equal(t, rec.KID, got.KID)
	})

	t.Run("GetActive returns ErrRecordNotFound for unknown tenant", func(t *testing.T) {
		_, err := s.Get(t.Context(), testutil.RandomDID(t))
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("Get returns ErrRecordNotFound for unknown version", func(t *testing.T) {
		_, err := s.GetVersion(t.Context(), testutil.RandomDID(t), 7)
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("GetByKID returns the matching key", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))

		got, err := s.GetByKID(t.Context(), rec.KID)
		require.NoError(t, err)
		require.Equal(t, rec.Tenant, got.Tenant)
		require.Equal(t, rec.Version, got.Version)
	})

	t.Run("GetByKID returns ErrRecordNotFound for unknown kid", func(t *testing.T) {
		_, err := s.GetByKID(t.Context(), "z6LSnope")
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("Add rejects a duplicate (tenant, version)", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))
		err := s.Add(t.Context(), rec)
		require.ErrorIs(t, err, store.ErrRecordExists)
	})

	t.Run("Add rejects a second active key for a tenant", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))

		second := rec
		second.Version = 2
		second.KID = dummyKID(rec.Tenant, 2)
		second.VaultKey = wrapkey.VaultKey(rec.Tenant, 2)
		err := s.Add(t.Context(), second)
		require.ErrorIs(t, err, store.ErrRecordExists)
	})

	t.Run("Add rejects a duplicate kid", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))

		// A different tenant reusing the same kid must be rejected — the
		// kid (fingerprint) is globally unique.
		dup := randomInput(t)
		dup.KID = rec.KID
		err := s.Add(t.Context(), dup)
		require.ErrorIs(t, err, store.ErrRecordExists)
	})

	t.Run("archive then add a new active version (rotation)", func(t *testing.T) {
		rec := randomInput(t)
		tenant := rec.Tenant
		require.NoError(t, s.Add(t.Context(), rec))

		// Archive v1, then a new active v2 can be added.
		require.NoError(t, s.Archive(t.Context(), tenant, 1))

		v1, err := s.GetVersion(t.Context(), tenant, 1)
		require.NoError(t, err)
		require.Equal(t, wrapkey.Archived, v1.Status)
		require.False(t, v1.ArchivedAt.IsZero())

		v2 := wrapkey.Input{
			Tenant:   tenant,
			Version:  2,
			KID:      dummyKID(tenant, 2),
			KEM:      wrapkey.X25519,
			VaultKey: wrapkey.VaultKey(tenant, 2),
		}
		require.NoError(t, s.Add(t.Context(), v2))

		active, err := s.Get(t.Context(), tenant)
		require.NoError(t, err)
		require.Equal(t, 2, active.Version)

		// Both versions are retained (archive-don't-destroy), newest first.
		all, err := s.List(t.Context(), tenant)
		require.NoError(t, err)
		require.Len(t, all, 2)
		require.Equal(t, 2, all[0].Version)
		require.Equal(t, 1, all[1].Version)
	})

	t.Run("Archive of an already-archived version returns ErrRecordNotFound", func(t *testing.T) {
		rec := randomInput(t)
		require.NoError(t, s.Add(t.Context(), rec))
		require.NoError(t, s.Archive(t.Context(), rec.Tenant, 1))

		first, err := s.GetVersion(t.Context(), rec.Tenant, 1)
		require.NoError(t, err)

		// Re-archiving must not re-stamp the original archival time.
		require.ErrorIs(t, s.Archive(t.Context(), rec.Tenant, 1), store.ErrRecordNotFound)
		again, err := s.GetVersion(t.Context(), rec.Tenant, 1)
		require.NoError(t, err)
		require.Equal(t, wrapkey.Archived, again.Status)
		require.True(t, first.ArchivedAt.Equal(again.ArchivedAt))
	})

	t.Run("Archive returns ErrRecordNotFound for unknown version", func(t *testing.T) {
		err := s.Archive(t.Context(), testutil.RandomDID(t), 1)
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("DeleteByTenant removes every version", func(t *testing.T) {
		rec := randomInput(t)
		tenant := rec.Tenant
		require.NoError(t, s.Add(t.Context(), rec))
		require.NoError(t, s.Archive(t.Context(), tenant, 1))
		v2 := wrapkey.Input{
			Tenant:   tenant,
			Version:  2,
			KID:      dummyKID(tenant, 2),
			KEM:      wrapkey.X25519,
			VaultKey: wrapkey.VaultKey(tenant, 2),
		}
		require.NoError(t, s.Add(t.Context(), v2))

		require.NoError(t, s.Delete(t.Context(), tenant))

		all, err := s.List(t.Context(), tenant)
		require.NoError(t, err)
		require.Empty(t, all)
		_, err = s.Get(t.Context(), tenant)
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("DeleteByTenant is idempotent for an unknown tenant", func(t *testing.T) {
		require.NoError(t, s.Delete(t.Context(), testutil.RandomDID(t)))
	})
}

func TestHelpers(t *testing.T) {
	tenant, err := did.Parse("did:plc:abc123")
	require.NoError(t, err)

	require.Equal(t, "/tenant/did:plc:abc123/wrap/1", wrapkey.VaultKey(tenant, 1))
}
