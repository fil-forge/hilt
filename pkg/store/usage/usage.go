// Package usage defines the store of the usage counts gateways report: the
// figures only a gateway knows, which the upload service cannot supply.
//
// It holds egress, the bytes of object data a gateway sent to its clients, by
// bucket and by hour. A count is a total for its hour, which only grows, so
// the store keeps the largest total reported for the hour: reports may be
// repeated, and may arrive in any order.
//
// It also holds object counts, by bucket and by hour, as two totals over the
// life of the bucket: the objects it has gained and the objects it has lost.
// Each only grows, so the store keeps the largest of each reported for the
// hour, and the objects a bucket holds at an instant are the difference in
// the latest hour before it.
//
// Stored bytes are kept the same way, as their own two totals: the bytes the
// bucket has stored and removed, which are the sizes S3 lists for its
// versions and parts, never the bytes Forge holds for them.
package usage

import (
	"context"
	"math"
	"time"

	"github.com/fil-forge/ucantone/did"
)

// MaxBytes is the largest count the store holds for one hour, and the largest
// total it returns: a sum that would exceed it is MaxBytes.
const MaxBytes uint64 = math.MaxInt64

// AddBytes returns the sum of two byte counts, or [MaxBytes] if the sum would
// exceed it.
func AddBytes(a, b uint64) uint64 {
	if a > MaxBytes || b > MaxBytes-a {
		return MaxBytes
	}
	return a + b
}

// EgressCount is the bytes a provider's gateway sent from one bucket in one
// hour.
type EgressCount struct {
	// Bucket the bytes were read from.
	Bucket did.DID
	// Tenant the bucket belongs to, or belonged to if it has been deleted.
	Tenant did.DID
	// Hour is the start of the hour. It must be a whole hour.
	Hour time.Time
	// Bytes sent in the hour so far. It must not exceed [MaxBytes].
	Bytes uint64
}

// HourlyEgress is the bytes sent in one hour.
type HourlyEgress struct {
	// Hour is the start of the hour, in UTC.
	Hour time.Time
	// Bytes sent in the hour.
	Bytes uint64
}

// ObjectCount is the objects one bucket has gained and lost over its life, as
// of one hour.
type ObjectCount struct {
	// Bucket the objects are in.
	Bucket did.DID
	// Tenant the bucket belongs to, or belonged to if it has been deleted.
	Tenant did.DID
	// Hour is the start of the hour. It must be a whole hour.
	Hour time.Time
	// Added is the objects the bucket has ever gained, as of the hour. It
	// must not exceed [MaxObjects].
	Added uint64
	// Removed is the objects the bucket has ever lost, as of the hour. It
	// must not exceed [MaxObjects].
	Removed uint64
}

// MaxObjects is the largest total the store holds for an object count.
const MaxObjects uint64 = math.MaxInt64

// HourlyObjects is the objects a bucket had gained and lost as of one hour.
type HourlyObjects struct {
	// Hour is the start of the hour, in UTC.
	Hour time.Time
	// Added is the objects the bucket had ever gained.
	Added uint64
	// Removed is the objects the bucket had ever lost.
	Removed uint64
}

// Held returns the objects the bucket held: those gained less those lost, and
// none when more are recorded lost than gained.
func (h HourlyObjects) Held() uint64 {
	if h.Removed >= h.Added {
		return 0
	}
	return h.Added - h.Removed
}

// StorageCount is the bytes one bucket has stored and removed over its life,
// as of one hour.
type StorageCount struct {
	// Bucket the bytes are in.
	Bucket did.DID
	// Tenant the bucket belongs to, or belonged to if it has been deleted.
	Tenant did.DID
	// Hour is the start of the hour. It must be a whole hour.
	Hour time.Time
	// Added is the bytes the bucket has ever stored, as of the hour. It must
	// not exceed [MaxBytes].
	Added uint64
	// Removed is the bytes the bucket has ever removed, as of the hour. It
	// must not exceed [MaxBytes].
	Removed uint64
}

// HourlyStorage is the bytes a bucket had stored and removed as of one hour.
type HourlyStorage struct {
	// Hour is the start of the hour, in UTC.
	Hour time.Time
	// Added is the bytes the bucket had ever stored.
	Added uint64
	// Removed is the bytes the bucket had ever removed.
	Removed uint64
}

// Held returns the bytes the bucket held: those stored less those removed,
// and none when more are recorded removed than stored.
func (h HourlyStorage) Held() uint64 {
	if h.Removed >= h.Added {
		return 0
	}
	return h.Added - h.Removed
}

type Store interface {
	// SetEgress stores the counts a provider reported. A count larger than
	// the one the provider last reported for its bucket and hour takes its
	// place, and one that is not changes nothing. The counts are stored
	// together or not at all. It returns [store.ErrInvalidArgument] if
	// the provider, a bucket or a tenant is undef, an hour is not a whole
	// hour, a count exceeds [MaxBytes], or a bucket and hour appear twice.
	SetEgress(ctx context.Context, provider did.DID, counts []EgressCount) error
	// BucketEgress returns the bytes sent from a bucket in each hour starting
	// in [from, to), summed across providers, in ascending order. An hour
	// with no count is absent. A sum is at most [MaxBytes].
	BucketEgress(ctx context.Context, bucket did.DID, from, to time.Time) ([]HourlyEgress, error)
	// TenantEgress returns the bytes sent from a tenant's buckets, deleted
	// ones included, in each hour starting in [from, to), in ascending order.
	// An hour with no count is absent. A sum is at most [MaxBytes].
	TenantEgress(ctx context.Context, tenant did.DID, from, to time.Time) ([]HourlyEgress, error)
	// SetObjects stores the object counts a provider reported. A bucket and
	// hour keep the largest of each total reported for them, whichever
	// report it came in. The counts are stored together or not at all. It
	// returns [store.ErrInvalidArgument] if the provider, a bucket or a
	// tenant is undef, an hour is not a whole hour, a total exceeds
	// [MaxObjects], or a bucket and hour appear twice.
	SetObjects(ctx context.Context, provider did.DID, counts []ObjectCount) error
	// BucketObjects returns what is needed to say how many objects a bucket
	// held at any instant in (from, to]: the totals of the latest hour
	// starting before from, if there is one, then those of each hour
	// starting in [from, to), in ascending order. An hour in which the
	// bucket did not change is absent, and the bucket held then what the
	// hour before it says.
	BucketObjects(ctx context.Context, bucket did.DID, from, to time.Time) ([]HourlyObjects, error)
	// SetStorage stores the stored bytes a provider reported, as SetObjects
	// stores object counts, a total exceeding [MaxBytes] being refused.
	SetStorage(ctx context.Context, provider did.DID, counts []StorageCount) error
	// BucketStorage returns what is needed to say how many bytes a bucket
	// held at any instant in (from, to], as BucketObjects does for objects.
	BucketStorage(ctx context.Context, bucket did.DID, from, to time.Time) ([]HourlyStorage, error)
}

// Validate checks the counts of one report as [Store.SetEgress] states. The
// store applies it before writing.
func Validate(provider did.DID, counts []EgressCount) error {
	if provider == did.Undef {
		return invalid("provider is required")
	}
	for _, c := range counts {
		if c.Tenant == did.Undef {
			return invalid("tenant is required")
		}
	}
	return ValidateCounts(counts)
}

// ValidateCounts checks what a report says of each bucket and hour, whoever
// the buckets belong to: every bucket is named, every hour is a whole hour,
// no count exceeds [MaxBytes], and no bucket and hour appear twice. A caller
// that stores only some of a report's counts checks all of them with it, so
// the report is refused for a fault in a count it would not have stored.
func ValidateCounts(counts []EgressCount) error {
	type key struct {
		bucket did.DID
		hour   int64
	}
	seen := make(map[key]struct{}, len(counts))
	for _, c := range counts {
		switch {
		case c.Bucket == did.Undef:
			return invalid("bucket is required")
		case !c.Hour.Equal(c.Hour.Truncate(time.Hour)):
			return invalid("hour must be a whole hour")
		case c.Bytes > MaxBytes:
			return invalid("count is too large")
		}
		k := key{c.Bucket, c.Hour.Unix()}
		if _, ok := seen[k]; ok {
			return invalid("a bucket and hour may appear once")
		}
		seen[k] = struct{}{}
	}
	return nil
}

// ValidateObjects checks the object counts of one report as
// [Store.SetObjects] states. It is shared by the backends so they refuse the
// same reports.
func ValidateObjects(provider did.DID, counts []ObjectCount) error {
	if provider == did.Undef {
		return invalidObjects("provider is required")
	}
	for _, c := range counts {
		if c.Tenant == did.Undef {
			return invalidObjects("tenant is required")
		}
	}
	return ValidateObjectCounts(counts)
}

// ValidateObjectCounts checks what a report says of each bucket and hour,
// whoever the buckets belong to, as [ValidateCounts] does for egress.
func ValidateObjectCounts(counts []ObjectCount) error {
	type key struct {
		bucket did.DID
		hour   int64
	}
	seen := make(map[key]struct{}, len(counts))
	for _, c := range counts {
		switch {
		case c.Bucket == did.Undef:
			return invalidObjects("bucket is required")
		case !c.Hour.Equal(c.Hour.Truncate(time.Hour)):
			return invalidObjects("hour must be a whole hour")
		case c.Added > MaxObjects || c.Removed > MaxObjects:
			return invalidObjects("count is too large")
		}
		k := key{c.Bucket, c.Hour.Unix()}
		if _, ok := seen[k]; ok {
			return invalidObjects("a bucket and hour may appear once")
		}
		seen[k] = struct{}{}
	}
	return nil
}

// ValidateStorage checks the stored bytes of one report as [Store.SetStorage]
// states.
func ValidateStorage(provider did.DID, counts []StorageCount) error {
	if provider == did.Undef {
		return invalidStorage("provider is required")
	}
	for _, c := range counts {
		if c.Tenant == did.Undef {
			return invalidStorage("tenant is required")
		}
	}
	return ValidateStorageCounts(counts)
}

// ValidateStorageCounts checks what a report says of each bucket and hour,
// whoever the buckets belong to, as [ValidateCounts] does for egress.
func ValidateStorageCounts(counts []StorageCount) error {
	type key struct {
		bucket did.DID
		hour   int64
	}
	seen := make(map[key]struct{}, len(counts))
	for _, c := range counts {
		switch {
		case c.Bucket == did.Undef:
			return invalidStorage("bucket is required")
		case !c.Hour.Equal(c.Hour.Truncate(time.Hour)):
			return invalidStorage("hour must be a whole hour")
		case c.Added > MaxBytes || c.Removed > MaxBytes:
			return invalidStorage("count is too large")
		}
		k := key{c.Bucket, c.Hour.Unix()}
		if _, ok := seen[k]; ok {
			return invalidStorage("a bucket and hour may appear once")
		}
		seen[k] = struct{}{}
	}
	return nil
}
