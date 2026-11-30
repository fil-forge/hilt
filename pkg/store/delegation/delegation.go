package delegation

import (
	"context"
	"fmt"
	"time"

	"github.com/fil-forge/hilt/pkg/store"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/ipfs/go-cid"
)

// DueGrant is an access key whose grants over a subject are due for
// renewal.
type DueGrant struct {
	// Key is the access key holding the grants.
	Key did.DID
	// Subject is the bucket the grants are over, or [did.Undef] for
	// powerline grants.
	Subject did.DID
}

type Store interface {
	// ListByAudience retrieves a paginated list of delegation records for a given
	// audience, leaving out those that have expired, which stay stored until
	// [Store.DeleteExpired] removes them.
	ListByAudience(ctx context.Context, audience did.DID, opts ...store.PaginationOption) (store.Page[ucan.Delegation], error)
	// ListOver returns the unexpired delegations to audience over subject,
	// and the powerline ones, which reach every subject. It reads only those
	// rows, whatever else the audience holds.
	ListOver(ctx context.Context, audience, subject did.DID) ([]ucan.Delegation, error)
	// ProofChain recursively builds a proof chain of delegations from the given
	// audience to the given subject for the specified command. It returns the list
	// of delegations and their corresponding links in the order required for
	// invocation. i.e. starting from the root Delegation (issued by the Subject),
	// in strict sequence where the aud of the previous Delegation matches the iss
	// of the next Delegation. An expired delegation is in no chain, and of two
	// chains of the same length the one that lasts longer is returned, so a
	// key that holds a grant and its renewal is answered with the renewal. It
	// returns [store.ErrInvalidArgument] for an undef subject.
	ProofChain(ctx context.Context, aud did.DID, cmd ucan.Command, sub did.DID) ([]ucan.Delegation, []cid.Cid, error)
	// PutBatch stores a batch of delegation records in one transaction,
	// leaving one already stored alone. It returns [store.ErrInvalidArgument]
	// if the batch contains a nil delegation.
	PutBatch(ctx context.Context, delegation []ucan.Delegation) error
	// ListKeyGrants returns every delegation the tenant issued to one of its
	// access keys, for tenant deletion to revoke before the tenant's DID is
	// deactivated.
	ListKeyGrants(ctx context.Context, tenant did.DID) ([]ucan.Delegation, error)
	// WithdrawKeyGrantsStatement returns the write that takes every
	// delegation the tenant issued to one of its access keys out of the store
	// and records each as a revocation the tenant owes, for a task that
	// withdraws a tenant's grants in its own commit. The rows are chosen when
	// the statement runs, so the task withdraws what the keys hold at its
	// commit. A delegation the tenant did not issue, such as a bucket's root
	// delegation to the tenant, is left alone.
	WithdrawKeyGrantsStatement(tenant did.DID) store.Statement
	// WithdrawGrantsOverStatement is [Store.WithdrawKeyGrantsStatement]
	// narrowed to the delegations over subject held by the tenant's access
	// keys that are bound to one of principals, for a task that changes what
	// those principals may do on one bucket in its own commit. The keys'
	// delegations over every other subject are left alone.
	WithdrawGrantsOverStatement(tenant, subject did.DID, principals []string) store.Statement
	// WithdrawGrantsOfKeyStatement is [Store.WithdrawKeyGrantsStatement]
	// narrowed to one access key, for a task that deletes the key in its own
	// commit: the delegations the tenant issued to the key leave the store
	// and are recorded as revocations the tenant owes.
	WithdrawGrantsOfKeyStatement(tenant, key did.DID) store.Statement
	// WithdrawSubjectStatements returns the writes, to run in order in one
	// transaction, that take every delegation over subject out of the store,
	// for a task that deletes the bucket subject names in its own commit.
	// Those the tenant issued, whoever holds them, are recorded as
	// revocations the tenant owes; the rest, the bucket's root delegation to
	// the tenant among them, are deleted and not revoked. Powerline
	// delegations, which carry no subject, are left alone.
	WithdrawSubjectStatements(tenant, subject did.DID) []store.Statement
	// PutStatement returns the write that stores the delegations, leaving
	// one already stored alone, for a task that issues grants in its own
	// commit. It returns [store.ErrInvalidArgument] if the batch contains a
	// nil delegation.
	PutStatement(delegations []ucan.Delegation) (store.Statement, error)
	// DeleteTenantStatement returns the write that removes every delegation
	// of the tenant, for tenant deletion to run in its commit before the
	// rows of the tenant's keys and buckets go: those the tenant issued or
	// was issued, those its access keys hold, and those over its buckets. It
	// records no revocation.
	DeleteTenantStatement(tenant did.DID) store.Statement
	// TenantsWithGrantsDue returns the tenants that have an access key with a
	// grant due for renewal: the newest delegations the tenant issued to the
	// key over a subject expire before the given time. A delegation that
	// expires with its key is never due, since the next one would expire with
	// the key as well.
	TenantsWithGrantsDue(ctx context.Context, before time.Time) ([]did.DID, error)
	// GrantsDue returns, for the tenant, each access key and subject whose
	// grants are due for renewal, as [Store.TenantsWithGrantsDue] finds them.
	GrantsDue(ctx context.Context, tenant did.DID, before time.Time) ([]DueGrant, error)
	// DeleteExpired removes the delegations that expired before the given
	// time and returns how many it removed. An expired delegation is in no
	// proof chain and needs no revocation. A grant that is due for renewal
	// ([Store.TenantsWithGrantsDue]) is kept even once it has expired: it is
	// the record that its key should hold a grant, which a late renewal
	// issues from.
	DeleteExpired(ctx context.Context, before time.Time) (int64, error)
}

// ProofChainsOver returns the chains that reach the bucket from the delegations
// the access key holds over it, scoped to the bucket or powerline: the links
// of each chain, from the bucket's root delegation down, keyed by the CID of
// the delegation the chain ends in, and every delegation the chains use, each
// once. A delegation with no chain to the bucket is left out.
//
// A chain is looked up by command, so it ends in whichever of the key's
// delegations proves the command, which need not be the one it was looked
// up for when two of them cover the same command. Keying it by its own last
// link keeps every entry a chain to the delegation it names. A command is
// looked up once: a key whose grant is being renewed holds two of every
// command, and both would find the same chain.
func ProofChainsOver(ctx context.Context, s Store, key, bucket did.DID) (map[cid.Cid][]cid.Cid, []ucan.Delegation, error) {
	held, err := s.ListOver(ctx, key, bucket)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the access key's delegations over the bucket: %w", err)
	}
	chains := map[cid.Cid][]cid.Cid{}
	var blocks []ucan.Delegation
	seen := map[cid.Cid]bool{}
	looked := map[string]bool{}
	for _, d := range held {
		if looked[d.Command().String()] {
			continue
		}
		looked[d.Command().String()] = true
		proofs, links, err := s.ProofChain(ctx, key, d.Command(), bucket)
		if err != nil {
			return nil, nil, fmt.Errorf("building the proof chain for %s: %w", d.Command(), err)
		}
		if len(proofs) == 0 {
			continue
		}
		chains[links[len(links)-1]] = links
		for _, p := range proofs {
			if !seen[p.Link()] {
				seen[p.Link()] = true
				blocks = append(blocks, p)
			}
		}
	}
	return chains, blocks, nil
}
