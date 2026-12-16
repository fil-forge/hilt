// Package postgres provides a PostgreSQL-backed implementation of usage.Store.
package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/fil-forge/hilt/pkg/store/pglock"
	"github.com/fil-forge/hilt/pkg/store/usage"
	"github.com/fil-forge/ucantone/did"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

var _ usage.Store = (*Store)(nil)

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) SetEgress(ctx context.Context, provider did.DID, counts []usage.EgressCount) error {
	if err := usage.Validate(provider, counts); err != nil {
		return err
	}
	if len(counts) == 0 {
		return nil
	}
	buckets := make([]string, len(counts))
	hours := make([]time.Time, len(counts))
	tenants := make([]string, len(counts))
	sent := make([]int64, len(counts))
	for i, c := range counts {
		buckets[i] = c.Bucket.String()
		hours[i] = c.Hour.UTC()
		tenants[i] = c.Tenant.String()
		sent[i] = int64(c.Bytes)
	}

	tx, err := pglock.Begin(ctx, s.pool)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) // no-op once committed; rolls back on any early return

	// One statement for the whole report. Validate has refused a bucket and
	// hour named twice, which the upsert could not apply. A row keeps the
	// larger of its total and the reported one.
	if _, err := tx.Exec(ctx, `
		INSERT INTO egress_usage (provider_id, bucket_id, hour, tenant_id, bytes_sent)
		SELECT $1, c.bucket_id, c.hour, c.tenant_id, c.bytes_sent
		FROM unnest($2::text[], $3::timestamptz[], $4::text[], $5::bigint[])
			AS c(bucket_id, hour, tenant_id, bytes_sent)
		ON CONFLICT (provider_id, bucket_id, hour) DO UPDATE
		SET bytes_sent = EXCLUDED.bytes_sent, tenant_id = EXCLUDED.tenant_id, updated_at = NOW()
		WHERE egress_usage.bytes_sent < EXCLUDED.bytes_sent
	`, provider.String(), buckets, hours, tenants, sent); err != nil {
		return fmt.Errorf("storing egress counts: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	return nil
}

func (s *Store) BucketEgress(ctx context.Context, bucket did.DID, from, to time.Time) ([]usage.HourlyEgress, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT hour, LEAST(SUM(bytes_sent), $4::bigint)::bigint
		FROM egress_usage
		WHERE bucket_id = $1 AND hour >= $2 AND hour < $3
		GROUP BY hour
		ORDER BY hour
	`, bucket.String(), from.UTC(), to.UTC(), int64(usage.MaxBytes))
	if err != nil {
		return nil, fmt.Errorf("reading bucket egress: %w", err)
	}
	return collect(rows)
}

func (s *Store) TenantEgress(ctx context.Context, tenant did.DID, from, to time.Time) ([]usage.HourlyEgress, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT hour, LEAST(SUM(bytes_sent), $4::bigint)::bigint
		FROM egress_usage
		WHERE tenant_id = $1 AND hour >= $2 AND hour < $3
		GROUP BY hour
		ORDER BY hour
	`, tenant.String(), from.UTC(), to.UTC(), int64(usage.MaxBytes))
	if err != nil {
		return nil, fmt.Errorf("reading tenant egress: %w", err)
	}
	return collect(rows)
}

func collect(rows pgx.Rows) ([]usage.HourlyEgress, error) {
	defer rows.Close()
	out := []usage.HourlyEgress{}
	for rows.Next() {
		var (
			hour  time.Time
			bytes int64
		)
		if err := rows.Scan(&hour, &bytes); err != nil {
			return nil, fmt.Errorf("scanning egress: %w", err)
		}
		out = append(out, usage.HourlyEgress{Hour: hour.UTC(), Bytes: uint64(bytes)})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading egress: %w", err)
	}
	return out, nil
}

func (s *Store) SetObjects(ctx context.Context, provider did.DID, counts []usage.ObjectCount) error {
	if err := usage.ValidateObjects(provider, counts); err != nil {
		return err
	}
	rows := make([]totals, len(counts))
	for i, c := range counts {
		rows[i] = totals{c.Bucket, c.Tenant, c.Hour, c.Added, c.Removed}
	}
	if err := s.setTotals(ctx, "object_usage", provider, rows); err != nil {
		return fmt.Errorf("storing object counts: %w", err)
	}
	return nil
}

func (s *Store) SetStorage(ctx context.Context, provider did.DID, counts []usage.StorageCount) error {
	if err := usage.ValidateStorage(provider, counts); err != nil {
		return err
	}
	rows := make([]totals, len(counts))
	for i, c := range counts {
		rows[i] = totals{c.Bucket, c.Tenant, c.Hour, c.Added, c.Removed}
	}
	if err := s.setTotals(ctx, "storage_usage", provider, rows); err != nil {
		return fmt.Errorf("storing stored bytes: %w", err)
	}
	return nil
}

func (s *Store) BucketObjects(ctx context.Context, bucket did.DID, from, to time.Time) ([]usage.HourlyObjects, error) {
	rows, err := s.bucketTotals(ctx, "object_usage", bucket, from, to)
	if err != nil {
		return nil, fmt.Errorf("reading bucket objects: %w", err)
	}
	out := make([]usage.HourlyObjects, len(rows))
	for i, r := range rows {
		out[i] = usage.HourlyObjects{Hour: r.hour, Added: r.added, Removed: r.removed}
	}
	return out, nil
}

func (s *Store) BucketStorage(ctx context.Context, bucket did.DID, from, to time.Time) ([]usage.HourlyStorage, error) {
	rows, err := s.bucketTotals(ctx, "storage_usage", bucket, from, to)
	if err != nil {
		return nil, fmt.Errorf("reading bucket stored bytes: %w", err)
	}
	out := make([]usage.HourlyStorage, len(rows))
	for i, r := range rows {
		out[i] = usage.HourlyStorage{Hour: r.hour, Added: r.added, Removed: r.removed}
	}
	return out, nil
}

// totals is one bucket's two totals as of one hour, object counts or stored
// bytes alike.
type totals struct {
	bucket, tenant did.DID
	hour           time.Time
	added, removed uint64
}

// setTotals stores validated totals in table, object_usage or storage_usage,
// which share their shape.
func (s *Store) setTotals(ctx context.Context, table string, provider did.DID, counts []totals) error {
	if len(counts) == 0 {
		return nil
	}
	buckets := make([]string, len(counts))
	hours := make([]time.Time, len(counts))
	tenants := make([]string, len(counts))
	added := make([]int64, len(counts))
	removed := make([]int64, len(counts))
	for i, c := range counts {
		buckets[i] = c.bucket.String()
		hours[i] = c.hour.UTC()
		tenants[i] = c.tenant.String()
		added[i] = int64(c.added)
		removed[i] = int64(c.removed)
	}

	tx, err := pglock.Begin(ctx, s.pool)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) // no-op once committed; rolls back on any early return

	// One statement for the whole report. Validation has refused a bucket
	// and hour named twice, which the upsert could not apply. A row keeps the
	// larger of each of its totals and the reported one.
	if _, err := tx.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %[1]s (bucket_id, hour, provider_id, tenant_id, added, removed)
		SELECT c.bucket_id, c.hour, $1, c.tenant_id, c.added, c.removed
		FROM unnest($2::text[], $3::timestamptz[], $4::text[], $5::bigint[], $6::bigint[])
			AS c(bucket_id, hour, tenant_id, added, removed)
		ON CONFLICT (bucket_id, hour) DO UPDATE
		SET added = GREATEST(%[1]s.added, EXCLUDED.added),
			removed = GREATEST(%[1]s.removed, EXCLUDED.removed),
			updated_at = NOW()
		WHERE %[1]s.added < EXCLUDED.added OR %[1]s.removed < EXCLUDED.removed
	`, table), provider.String(), buckets, hours, tenants, added, removed); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}
	return nil
}

// bucketTotals reads a bucket's totals from table: the latest hour starting
// before from, then each hour starting in [from, to), ascending.
func (s *Store) bucketTotals(ctx context.Context, table string, bucket did.DID, from, to time.Time) ([]totals, error) {
	// The first arm is the latest hour starting before the range, which says
	// what the bucket held as the range opened: one row, read from the end
	// of the index, however long the bucket's history is.
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		(SELECT hour, added, removed FROM %[1]s
			WHERE bucket_id = $1 AND hour < $2
			ORDER BY hour DESC LIMIT 1)
		UNION ALL
		(SELECT hour, added, removed FROM %[1]s
			WHERE bucket_id = $1 AND hour >= $2 AND hour < $3)
		ORDER BY hour
	`, table), bucket.String(), from.UTC(), to.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []totals{}
	for rows.Next() {
		var (
			hour           time.Time
			added, removed int64
		)
		if err := rows.Scan(&hour, &added, &removed); err != nil {
			return nil, fmt.Errorf("scanning: %w", err)
		}
		out = append(out, totals{hour: hour.UTC(), added: uint64(added), removed: uint64(removed)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
