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

// BucketHoldings reads both tables in one statement: each table's latest hour
// starting before from and its hours in [from, to), joined on the hour.
func (s *Store) BucketHoldings(ctx context.Context, bucket did.DID, from, to time.Time) ([]usage.HourlyHoldings, error) {
	// The first arm of each side is the latest hour starting before the
	// range, which says what the bucket held as the range opened: one row,
	// read from the end of the index, however long the bucket's history is.
	rows, err := s.pool.Query(ctx, `
		WITH o AS (
			(SELECT hour, added, removed FROM object_usage
				WHERE bucket_id = $1 AND hour < $2
				ORDER BY hour DESC LIMIT 1)
			UNION ALL
			(SELECT hour, added, removed FROM object_usage
				WHERE bucket_id = $1 AND hour >= $2 AND hour < $3)
		), st AS (
			(SELECT hour, added, removed FROM storage_usage
				WHERE bucket_id = $1 AND hour < $2
				ORDER BY hour DESC LIMIT 1)
			UNION ALL
			(SELECT hour, added, removed FROM storage_usage
				WHERE bucket_id = $1 AND hour >= $2 AND hour < $3)
		)
		SELECT COALESCE(o.hour, st.hour) AS hour, o.added, o.removed, st.added, st.removed
		FROM o FULL OUTER JOIN st ON o.hour = st.hour
		ORDER BY hour
	`, bucket.String(), from.UTC(), to.UTC())
	if err != nil {
		return nil, fmt.Errorf("reading bucket holdings: %w", err)
	}
	defer rows.Close()
	out := []usage.HourlyHoldings{}
	var objects, storage *usage.Totals
	for rows.Next() {
		var (
			hour                               time.Time
			oAdded, oRemoved, sAdded, sRemoved *int64
		)
		if err := rows.Scan(&hour, &oAdded, &oRemoved, &sAdded, &sRemoved); err != nil {
			return nil, fmt.Errorf("scanning bucket holdings: %w", err)
		}
		// A side with no row this hour keeps its latest totals.
		if oAdded != nil {
			objects = &usage.Totals{Added: uint64(*oAdded), Removed: uint64(*oRemoved)}
		}
		if sAdded != nil {
			storage = &usage.Totals{Added: uint64(*sAdded), Removed: uint64(*sRemoved)}
		}
		h := usage.HourlyHoldings{Hour: hour.UTC(), Objects: objects, Storage: storage}
		// The two tables' latest hours before the range may differ: only the
		// later, which carries both, opens the range.
		if n := len(out); n > 0 && hour.Before(from) {
			out[n-1] = h
			continue
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading bucket holdings: %w", err)
	}
	return out, nil
}
