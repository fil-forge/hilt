// Package auth provides the request authorization service for the Hilt UCAN RPC
// handlers: it authenticates SigV4/SigV4a signatures, resolves the access key
// and tenant, and enforces the provider/region constraints shared by every S3
// command.
package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	s3bkt "github.com/fil-forge/libforge/commands/s3/bucket"
	"github.com/ipfs/go-cid"

	"github.com/fil-forge/hilt/pkg/bucketpolicy"
	"github.com/fil-forge/hilt/pkg/grant"
	"github.com/fil-forge/hilt/pkg/s3perm"
	"github.com/fil-forge/hilt/pkg/sigv4"
	"github.com/fil-forge/hilt/pkg/store"
	"github.com/fil-forge/hilt/pkg/store/accesskey"
	"github.com/fil-forge/hilt/pkg/store/bucket"
	bucketpolicystore "github.com/fil-forge/hilt/pkg/store/bucketpolicy"
	delegationstore "github.com/fil-forge/hilt/pkg/store/delegation"
	principalstore "github.com/fil-forge/hilt/pkg/store/principal"
	"github.com/fil-forge/hilt/pkg/store/provider"
	"github.com/fil-forge/hilt/pkg/store/tenant"
	"github.com/fil-forge/hilt/pkg/tasks"
	"github.com/fil-forge/hilt/pkg/vault"
	s3 "github.com/fil-forge/libforge/commands/s3"
	"github.com/fil-forge/libforge/taskrunner"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/multikey"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/multiformats/go-multibase"
	"go.uber.org/zap"
)

// AuthorizedRequest is the authenticated, authorized context of an S3 RPC
// request: the verified caller's access key and tenant, the region the request
// is scoped to (served by the tenant's provider), and the S3 permissions the
// key holds. Command-specific permission checks use Permissions.
type AuthorizedRequest struct {
	AccessKey accesskey.Record
	Tenant    tenant.Record
	// Provider is the tenant's regional provider, confirmed to serve Region.
	Provider provider.Record
	Region   string
	// Permissions is the set of S3 actions the credential holds, which the
	// operation's action is confirmed to be in. A service key holds its own
	// permission set; a principal-bound key holds its principal's effective set
	// on Bucket, or s3:ListAllMyBuckets alone for ListBuckets. For a
	// write-locked tenant it is that set less the actions a write-locked
	// tenant does not keep ([grant.LimitToTenantStatus]).
	Permissions []string
	// Operation is the S3 operation the (signature-verified) request performs. The
	// access key is confirmed to hold its permissions, and those the request's
	// headers add; handlers check it matches the operation they serve.
	Operation Operation
	// BucketName is the bucket name from the request.
	BucketName string
	// Bucket is the resolved bucket the request addresses, when the operation acts
	// on an existing bucket. It is confirmed to belong to the tenant and to be
	// within the access key's bucket scope. Nil for ListBuckets and CreateBucket.
	Bucket *bucket.Record
	// SourceBucketName and SourceBucket are the copy source's bucket, for the copy
	// operations (Operation.CopiesSource()): resolved, tenant-checked and
	// scope-checked like Bucket, with the access key confirmed to hold
	// SourcePermission there. Empty and nil for every other operation.
	// SourceBucket is Bucket itself when the copy stays within one bucket.
	SourceBucketName string
	SourceBucket     *bucket.Record
	// SourcePermission is the S3 permission confirmed on the copy source:
	// the version read when the source names a version, the object read
	// otherwise. Empty for every other operation.
	SourcePermission string
	// Signed is the parsed, verified request signature. Handlers use it to derive
	// the verification key and to inspect the requested action.
	Signed *sigv4.SignedRequest
	// Grants are the access key's stored grants over Bucket and SourceBucket,
	// with their chains from each bucket's root delegation, read in the
	// snapshot the decision is read in. Every change to what a key may do on
	// a bucket revokes the key's grants over it, so a gateway that holds an
	// answer carrying them can tell, from their revocation, that the answer
	// is out of date. Empty when the request names no bucket.
	Grants Grants
}

// Grants are delegations with the chains they rest on.
type Grants struct {
	// Chains maps each grant's CID to the links of its chain, from the
	// bucket's root delegation down to the grant.
	Chains map[cid.Cid][]cid.Cid
	// Delegations are every delegation the chains use, each once.
	Delegations []ucan.Delegation
}

// Has reports whether d is among the delegations.
func (g Grants) Has(d ucan.Delegation) bool {
	return slices.ContainsFunc(g.Delegations, func(x ucan.Delegation) bool { return x.Link() == d.Link() })
}

// Authorizer authenticates and authorizes S3 RPC requests. It is the shared
// authorization service injected into the S3 command handlers.
type Authorizer struct {
	logger     *zap.Logger
	accessKeys accesskey.Store
	tenants    tenant.Store
	providers  provider.Store
	buckets    bucket.Store
	principals principalstore.Store
	policies   bucketpolicystore.Store
	// delegations holds the access keys' grants, which an authorized request
	// carries.
	delegations delegationstore.Store
	secrets     vault.Vault
	// changes finds and waits for the queued changes to a tenant's authority.
	// Nil skips the wait.
	changes TenantChanges
	// snapshots opens the read snapshot a decision is read in. Nil reads
	// each record on its own.
	snapshots Snapshots
}

// Snapshots is what [Authorizer.Authorize] needs to read everything it
// decides from one state of the database. [*pglock.Snapshots] satisfies it.
type Snapshots interface {
	// Read runs fn with ctx carrying a read-only snapshot that every store
	// read made with that ctx joins, so that a write committing while fn
	// runs is seen by none of them.
	Read(ctx context.Context, fn func(ctx context.Context) error) error
}

// TenantChanges is what [Authorizer.Authorize] needs of the task runner to
// hold a request back while a change to its tenant's authority is queued or
// running. [*taskrunner.Runner] satisfies it.
type TenantChanges interface {
	// Pending returns the unfinished tasks on the queue for each of subjects
	// that has any, running or waiting, oldest first. With no action named it
	// returns tasks of every action.
	Pending(ctx context.Context, queueName string, subjects []string, opts ...taskrunner.PendingOption) (map[string][]taskrunner.TaskID, error)
	// WaitAll waits until every one of the tasks has finished, however it
	// ended. Its error is the wait's own: ctx ended, or a read failed.
	WaitAll(ctx context.Context, queueName string, ids ...taskrunner.TaskID) (map[taskrunner.TaskID]taskrunner.Completion, error)
}

// Option configures an [Authorizer].
type Option func(*Authorizer)

// WithTenantChanges makes [Authorizer.Authorize] wait for the tenant's
// unfinished tasks on queue-tenant before it reads the tenant's state.
func WithTenantChanges(changes TenantChanges) Option {
	return func(a *Authorizer) { a.changes = changes }
}

// WithSnapshots makes [Authorizer.Authorize] and [Authorizer.ReadSnapshot]
// read in one snapshot of the database.
func WithSnapshots(snapshots Snapshots) Option {
	return func(a *Authorizer) { a.snapshots = snapshots }
}

// NewAuthorizer constructs the shared authorization service.
func NewAuthorizer(
	logger *zap.Logger,
	accessKeys accesskey.Store,
	tenants tenant.Store,
	providers provider.Store,
	buckets bucket.Store,
	principals principalstore.Store,
	policies bucketpolicystore.Store,
	delegations delegationstore.Store,
	secrets vault.Vault,
	opts ...Option,
) *Authorizer {
	a := &Authorizer{
		logger:      logger,
		accessKeys:  accessKeys,
		tenants:     tenants,
		providers:   providers,
		buckets:     buckets,
		principals:  principals,
		policies:    policies,
		delegations: delegations,
		secrets:     secrets,
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// Authorize authenticates and authorizes an S3 RPC request. It verifies the
// SigV4/SigV4a signature and time bounds, resolves the access key and its
// tenant, confirms the invocation issuer is the tenant's provider, and
// validates the request region against that provider.
//
// Finally, the requested S3 operation is authorized for the credential. A
// service key is checked against its own permissions and bucket scope. A
// principal-bound key holds what the bucket's policy grants its principal: the
// effective set is computed per request, an empty one hides the bucket
// ([ErrUnknownBucket]) and an action outside a non-empty one is refused
// ([ErrOperationNotPermitted]). A key whose principal was removed is refused
// ([ErrUnknownAccessKey]).
//
// The tenant's status decides first. A disabled tenant is refused every
// request ([ErrTenantDisabled]). A write-locked tenant is refused a request
// that needs a permission it does not keep ([ErrTenantWriteLocked],
// [s3perm.KeptWhenWriteLocked]), whatever the credential holds: an upload, a
// copy, a bucket creation, a change to configuration. Its reads, listings
// and deletions are decided as an active tenant's are, and the permissions
// returned are the credential's less those the tenant does not keep, so the
// set a gateway caches lets it refuse the same requests itself.
//
// A change to the tenant's authority that is queued or running on the task
// runner holds the request back (see [WithTenantChanges]): once the request
// is authenticated, Authorize waits for every unfinished task on
// queue-tenant for the tenant, for up to [PendingChangeWait], and answers
// from the state they leave. A wait that runs out is
// [ErrTemporarilyUnavailable]. The access key is read before the wait, since
// it names the tenant and holds the secret the signature is checked with.
//
// Everything the decision rests on is then read in one snapshot of the
// database (see [WithSnapshots]): the access key again, so a key a change
// deleted meanwhile is [ErrUnknownAccessKey], the tenant, the provider, the
// buckets, the principal and the policies. A change submitted after the wait
// can commit while Authorize reads, and is seen by none of those reads, so
// the decision is the one the state before it gives, whole. The key's stored
// grants over the buckets the request acts on are read in the same snapshot
// and returned with the decision ([AuthorizedRequest.Grants]).
//
// Note that the caller must still check the operation matches the handler's
// operation: Authorize decides any operation, and a handler serves one.
func (a *Authorizer) Authorize(ctx context.Context, issuer did.DID, req s3.Request) (*AuthorizedRequest, error) {
	sr, err := sigv4.Parse(sigv4.Request{
		Method:  req.Method,
		Headers: req.Headers,
		URL:     req.URL,
	})
	if err != nil {
		a.logger.Debug("rejecting unparseable request signature", zap.Error(err))
		return nil, ErrMalformedSignature
	}
	log := a.logger.With(zap.String("access_key", sr.AccessKeyID), zap.Strings("regions", sr.Regions))
	log.Debug("authorizing request")

	accessKeyID, err := did.Parse(did.KeyPrefix + sr.AccessKeyID)
	if err != nil {
		log.Debug("rejecting invalid access key id", zap.Error(err))
		return nil, ErrInvalidAccessKeyID
	}

	akRec, err := a.accessKeys.Get(ctx, accessKeyID)
	if errors.Is(err, store.ErrRecordNotFound) {
		log.Debug("rejecting unknown access key")
		return nil, ErrUnknownAccessKey
	} else if err != nil {
		return nil, lookupError(log, "access key", err)
	}
	log = log.With(zap.Stringer("tenant", akRec.Tenant))

	// Reject expired access keys before touching the vault. ValidateTimeBounds
	// (below) bounds the signature's freshness, not the credential's lifetime.
	if akRec.ExpiresAt != nil && time.Now().After(*akRec.ExpiresAt) {
		log.Debug("rejecting expired access key", zap.Timep("expires_at", akRec.ExpiresAt))
		return nil, ErrAccessKeyExpired
	}

	// Authenticate: verify the request signature using the access key's secret.
	signer, err := a.AccessKeySigner(ctx, akRec.Tenant, accessKeyID)
	if err != nil {
		log.Error("loading access key", zap.Error(err))
		return nil, err
	}
	secret, err := EncodeSecret(signer)
	if err != nil {
		return nil, err
	}
	if err := sigv4.Verify(sr, secret); err != nil {
		log.Debug("rejecting invalid request signature", zap.Error(err))
		return nil, ErrSignatureMismatch
	}
	if err := sigv4.ValidateTimeBounds(sr, time.Now()); err != nil {
		log.Debug("rejecting request outside its validity window", zap.Error(err))
		return nil, ErrSignatureExpired
	}

	if err := a.awaitTenantChanges(ctx, log, akRec.Tenant); err != nil {
		return nil, err
	}

	var out *AuthorizedRequest
	err = a.ReadSnapshot(ctx, func(ctx context.Context) error {
		var err error
		out, err = a.decide(ctx, log, issuer, req, sr, accessKeyID)
		if err != nil {
			return err
		}
		out.Grants, err = a.grants(ctx, out)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// grants reads the access key's grants over the buckets the request acts on.
func (a *Authorizer) grants(ctx context.Context, authz *AuthorizedRequest) (Grants, error) {
	var out Grants
	seen := map[cid.Cid]bool{}
	for _, b := range []*bucket.Record{authz.Bucket, authz.SourceBucket} {
		if b == nil {
			continue
		}
		chains, blocks, err := delegationstore.ProofChainsOver(ctx, a.delegations, authz.AccessKey.ID, b.ID)
		if err != nil {
			return Grants{}, fmt.Errorf("reading the access key's grants over %s: %w", b.ID, err)
		}
		if out.Chains == nil {
			out.Chains = map[cid.Cid][]cid.Cid{}
		}
		for link, chain := range chains {
			out.Chains[link] = chain
		}
		for _, d := range blocks {
			if !seen[d.Link()] {
				seen[d.Link()] = true
				out.Delegations = append(out.Delegations, d)
			}
		}
	}
	return out, nil
}

// ReadSnapshot runs fn with ctx carrying one read snapshot of the database,
// which every store read made with that ctx joins (see [WithSnapshots]).
// Without snapshots it runs fn with ctx as it is.
func (a *Authorizer) ReadSnapshot(ctx context.Context, fn func(ctx context.Context) error) error {
	if a.snapshots == nil {
		return fn(ctx)
	}
	return a.snapshots.Read(ctx, fn)
}

// decide is the part of [Authorizer.Authorize] that follows authentication
// and the wait, reading through ctx, which carries the read snapshot.
func (a *Authorizer) decide(ctx context.Context, log *zap.Logger, issuer did.DID, req s3.Request, sr *sigv4.SignedRequest, accessKeyID did.DID) (*AuthorizedRequest, error) {
	// The key was read before the wait, to learn which tenant to wait for,
	// and a change since may have deleted it. The request is decided on the
	// key as the snapshot has it.
	akRec, err := a.accessKeys.Get(ctx, accessKeyID)
	if errors.Is(err, store.ErrRecordNotFound) {
		log.Debug("rejecting an access key deleted before the decision")
		return nil, ErrUnknownAccessKey
	} else if err != nil {
		return nil, lookupError(log, "access key", err)
	}
	if akRec.ExpiresAt != nil && time.Now().After(*akRec.ExpiresAt) {
		log.Debug("rejecting expired access key", zap.Timep("expires_at", akRec.ExpiresAt))
		return nil, ErrAccessKeyExpired
	}

	// The status, and everything else decide reads, is read in the snapshot,
	// so a change that commits while decide runs leaves the decision as the
	// state before it gives. The key's stored grants are read in the same
	// snapshot, after the decision, and returned with it. Every
	// change to what a key may do on a bucket withdraws the key's grants over
	// it in the commit that makes the change, and revokes them. So an answer
	// built from the state before a change carries grants the change
	// revokes, and the gateway does not keep it. The one answer that carries
	// none is for a key whose actions on the bucket map to no Forge command,
	// such as bucket configuration alone. That is safe only because the
	// gateway decides no such action from its cache and always asks again.
	tenantRec, err := a.tenants.Get(ctx, akRec.Tenant)
	if err != nil {
		log.Error("looking up tenant", zap.Error(err))
		return nil, fmt.Errorf("looking up tenant: %w", err)
	}
	// Disabled is the hard lock-out state (lifecycle Active → Disabled → delete).
	// A write-locked tenant is decided below, once the operation is known.
	if tenantRec.Status == tenant.Disabled {
		log.Debug("rejecting disabled tenant")
		return nil, ErrTenantDisabled
	}

	// The request is scoped to a region; the provider registered for it must be
	// the invocation issuer. Tenants are region-free, so this is the only issuer
	// check: any registered provider may act for any tenant, but only on
	// requests signed for its own region.
	prov, region, err := resolveProvider(ctx, a.providers, sr.Regions, issuer)
	if err != nil {
		log.Debug("rejecting request region", zap.Error(err))
		return nil, err
	}
	log = log.With(zap.String("region", region))

	// Determine the S3 operation the (verified) request performs and confirm the
	// access key is permitted to perform it. The operation is returned so the
	// handler can check it matches the operation it serves.
	c, err := classifyRequest(req)
	if err != nil {
		if errors.Is(err, ErrConflictingQuery) || errors.Is(err, ErrUnsupportedOperation) || errors.Is(err, ErrInvalidBody) {
			log.Debug("rejecting request", zap.Error(err))
			return nil, err
		}
		log.Debug("rejecting unsupported operation", zap.Error(err))
		return nil, ErrUnsupportedOperation
	}
	op, bucketName := c.op, c.bucket

	// A copy reads its source, and a write may set a lock or tags, each named
	// by a header. The path is always signed; a header only when listed, so
	// every header a decision was taken from must be covered by the signature
	// before the decision is trusted. What the credential needs is decided
	// with the rest of its access.
	if h, ok := unsignedHeader(sr, c.headers); ok {
		log.Debug("rejecting request whose header is not signed", zap.Stringer("operation", op), zap.String("header", h))
		return nil, fmt.Errorf("%w: %s", ErrUnsignedHeader, h)
	}
	// A DeleteObjects is decided on its body too, forwarded for that
	// operation alone: bound to the signature first, then read.
	if err := c.bindBody(sr, req); err != nil {
		log.Debug("rejecting request on its body", zap.Stringer("operation", op), zap.Error(err))
		return nil, err
	}

	// A write-locked tenant is refused whatever needs a permission it does
	// not keep, before the credential's own access is looked at: the refusal
	// is the tenant's, the same for every key. It is decided here, after the
	// headers and the body have added their permissions, so a delete is
	// decided on everything it asks for.
	if tenantRec.Status == tenant.WriteLocked {
		for _, perm := range c.permissions() {
			if !s3perm.KeptWhenWriteLocked(perm) {
				log.Debug("rejecting operation a write-locked tenant does not keep", zap.Stringer("operation", op), zap.String("permission", perm))
				return nil, ErrTenantWriteLocked
			}
		}
	}

	permissions, resolved, source, err := a.authorizeOperation(ctx, log, akRec, tenantRec, prov, c)
	if err != nil {
		return nil, err
	}
	// The gateway caches this set and decides later requests from it, so it
	// carries only what the tenant's status keeps.
	permissions = grant.LimitToTenantStatus(tenantRec.Status, permissions)
	var sourcePermission string
	if op.CopiesSource() {
		sourcePermission = c.sourcePermission()
	}

	log.Debug("request authorized", zap.Stringer("operation", op))
	return &AuthorizedRequest{
		AccessKey:        akRec,
		Tenant:           tenantRec,
		Provider:         prov,
		Region:           region,
		Permissions:      permissions,
		Operation:        op,
		BucketName:       bucketName,
		Bucket:           resolved,
		SourceBucketName: c.srcBucket,
		SourceBucket:     source,
		SourcePermission: sourcePermission,
		Signed:           sr,
	}, nil
}

// PendingChangeWait bounds how long authorization waits for a tenant's
// pending changes before answering that the service is temporarily
// unavailable.
const PendingChangeWait = 10 * time.Second

// awaitTenantChanges waits for the tenant's unfinished tasks on queue-tenant,
// each a change to what the tenant's keys may do, so that what is read after
// it is the state they leave. With none pending, the usual case, it costs one
// indexed read. A task that failed
// has finished and changed nothing, so how each ended is not read. The wait
// is bounded by [PendingChangeWait], and one that runs out is
// [ErrTemporarilyUnavailable]: nothing about the request was decided, and
// the caller retries.
func (a *Authorizer) awaitTenantChanges(ctx context.Context, log *zap.Logger, tenantID did.DID) error {
	if a.changes == nil {
		return nil
	}
	subject := tenantID.String()
	byTenant, err := a.changes.Pending(ctx, tasks.QueueTenant, []string{subject})
	pending := byTenant[subject]
	if err != nil {
		log.Error("looking up the tenant's pending changes", zap.Error(err))
		return fmt.Errorf("looking up the tenant's pending changes: %w", err)
	}
	if len(pending) == 0 {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, PendingChangeWait)
	defer cancel()
	if _, err := a.changes.WaitAll(waitCtx, tasks.QueueTenant, pending...); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			log.Info("waited out a change to the tenant still pending", zap.Int("tasks", len(pending)))
			return fmt.Errorf("%w: waited %s for a change to the tenant", ErrTemporarilyUnavailable, PendingChangeWait)
		}
		log.Error("waiting for the tenant's pending changes", zap.Error(err))
		return fmt.Errorf("waiting for the tenant's pending changes: %w", err)
	}
	return nil
}

// authorizeOperation decides what the credential may do: its own permission
// set, within its own bucket scope, for a service key, and the principal's
// effective set on the addressed bucket for a principal-bound key. It returns
// the permissions, the resolved bucket, which is nil for the operations that
// address none, and the resolved copy source, which is nil unless the
// operation copies one.
func (a *Authorizer) authorizeOperation(
	ctx context.Context,
	log *zap.Logger,
	akRec accesskey.Record,
	tenantRec tenant.Record,
	prov provider.Record,
	c classification,
) ([]string, *bucket.Record, *bucket.Record, error) {
	op, bucketName := c.op, c.bucket

	// A service key carries its own permissions and bucket scope, evaluated
	// against no policy.
	if akRec.Principal == nil {
		for _, perm := range c.permissions() {
			if !slices.Contains(akRec.Permissions, perm) {
				log.Debug("rejecting operation the access key lacks permission for", zap.Stringer("operation", op), zap.String("permission", perm))
				return nil, nil, nil, ErrOperationNotPermitted
			}
		}
		if !op.addressesExistingBucket() {
			return akRec.Permissions, nil, nil, nil
		}
		b, err := a.resolveBucketInScope(ctx, log, akRec, prov, tenantRec.ID, bucketName)
		if err != nil {
			return nil, nil, nil, err
		}
		// The copy's source is read under the same rules as its destination:
		// the key must hold the read permission, and the source bucket must be
		// the tenant's and within the key's scope.
		var source *bucket.Record
		if op.CopiesSource() {
			if !slices.Contains(akRec.Permissions, c.sourcePermission()) {
				log.Debug("rejecting copy by a key lacking the source permission", zap.Stringer("operation", op))
				return nil, nil, nil, ErrOperationNotPermitted
			}
			if c.srcBucket == bucketName {
				source = b
			} else if source, err = a.resolveBucketInScope(ctx, log, akRec, prov, tenantRec.ID, c.srcBucket); err != nil {
				return nil, nil, nil, err
			}
		}
		return akRec.Permissions, b, source, nil
	}

	principalID := *akRec.Principal
	log = log.With(zap.String("principal", principalID))

	if _, err := a.principals.Get(ctx, tenantRec.ID, principalID); err != nil {
		if errors.Is(err, store.ErrRecordNotFound) {
			// A principal's removal deletes its keys in the same commit, so a
			// key that outlives its principal is not one any write leaves;
			// report it as the unknown credential it should be.
			log.Debug("rejecting access key whose principal is gone")
			return nil, nil, nil, ErrUnknownAccessKey
		}
		return nil, nil, nil, lookupError(log, "principal", err)
	}

	switch op {
	case OpListBuckets:
		// Every principal lists the tenant's buckets; no policy is consulted.
		// The console filters the listing against the principal's access.
		return []string{"s3:ListAllMyBuckets"}, nil, nil, nil
	case OpCreateBucket, OpDeleteBucket, OpGetBucketPolicy, OpPutBucketPolicy, OpDeleteBucketPolicy, OpGetBucketPolicyStatus,
		OpGetBucketEncryption, OpPutBucketEncryption, OpDeleteBucketEncryption,
		OpPutBucketTagging, OpDeleteBucketTagging, OpPutBucketVersioning, OpPutObjectLockConfiguration,
		OpPutBucketCors, OpDeleteBucketCors:
		// No policy grants them: a key holding them would act outside, or
		// rewrite, the policy that granted it, or change the bucket's
		// configuration for every principal.
		log.Debug("rejecting bucket operation no policy grants", zap.Stringer("operation", op))
		return nil, nil, nil, ErrOperationNotPermitted
	}

	b, eff, err := a.principalAccess(ctx, log, prov, tenantRec.ID, principalID, bucketName, c.permissions()...)
	if err != nil {
		return nil, nil, nil, err
	}

	// The copy's source is a second decision, taken on the source bucket's own
	// policy: the principal's effective set there must permit the read, exactly
	// as the destination's set must permit the write. A source within the
	// destination bucket is decided on the set already computed.
	var source *bucket.Record
	if op.CopiesSource() {
		if c.srcBucket == bucketName {
			source = b
			if !slices.Contains(eff, c.sourcePermission()) {
				log.Debug("rejecting copy source outside the principal's effective set", zap.String("bucket", c.srcBucket))
				return nil, nil, nil, ErrOperationNotPermitted
			}
		} else if source, _, err = a.principalAccess(ctx, log, prov, tenantRec.ID, principalID, c.srcBucket, c.sourcePermission()); err != nil {
			return nil, nil, nil, err
		}
	}
	return eff, b, source, nil
}

// principalAccess resolves the bucket and confirms the principal holds every
// one of perms on it under the bucket's policy, returning the bucket and the
// principal's effective set there. A bucket the principal holds no action on
// is not a bucket it may learn exists, so an empty set reads as an unknown
// bucket rather than a refusal.
func (a *Authorizer) principalAccess(ctx context.Context, log *zap.Logger, prov provider.Record, tenantID did.DID, principalID, bucketName string, perms ...string) (*bucket.Record, []string, error) {
	b, err := a.resolveBucket(ctx, log, tenantID, bucketName)
	if err != nil {
		return nil, nil, err
	}
	eff, err := a.effectiveActions(ctx, log, principalID, b.ID)
	if err != nil {
		return nil, nil, err
	}
	if len(eff) == 0 {
		log.Debug("rejecting bucket outside the principal's reach", zap.String("bucket", bucketName))
		return nil, nil, ErrUnknownBucket
	}
	for _, perm := range perms {
		if !slices.Contains(eff, perm) {
			log.Debug("rejecting operation outside the principal's effective set", zap.String("permission", perm))
			return nil, nil, ErrOperationNotPermitted
		}
	}
	if err := a.assertServedBy(ctx, log, prov, b); err != nil {
		return nil, nil, err
	}
	return b, eff, nil
}

// EffectiveActions computes the actions the tenant's principal holds on the
// bucket, for a caller that has resolved both. A removed principal is
// [ErrUnknownAccessKey], the key bound to it being one no write leaves. An
// empty set is a bucket the principal cannot reach. A caller that reads
// anything else to go with the answer reads it in the same snapshot
// ([Authorizer.ReadSnapshot]).
func (a *Authorizer) EffectiveActions(ctx context.Context, tenantID did.DID, principalID string, bucketID did.DID) ([]string, error) {
	log := a.logger.With(zap.Stringer("tenant", tenantID), zap.String("principal", principalID), zap.Stringer("bucket", bucketID))
	if _, err := a.principals.Get(ctx, tenantID, principalID); err != nil {
		if errors.Is(err, store.ErrRecordNotFound) {
			return nil, fmt.Errorf("%w: its principal is gone", ErrUnknownAccessKey)
		}
		return nil, lookupError(log, "principal", err)
	}
	return a.effectiveActions(ctx, log, principalID, bucketID)
}

// effectiveActions computes the actions the principal holds on a bucket from
// that bucket's policy. A bucket with no policy grants nothing.
func (a *Authorizer) effectiveActions(ctx context.Context, log *zap.Logger, principalID string, bucketID did.DID) ([]string, error) {
	var doc *s3bkt.PolicyDocument
	rec, err := a.policies.Get(ctx, bucketID)
	if err == nil {
		doc = &rec.Policy
	} else if !errors.Is(err, store.ErrRecordNotFound) {
		return nil, lookupError(log, "bucket policy", err)
	}
	return bucketpolicy.Effective(doc, principalID), nil
}

// lookupError reports a failed read of the named record: an internal
// failure, logged as such.
func lookupError(log *zap.Logger, what string, err error) error {
	log.Error("looking up "+what, zap.Error(err))
	return fmt.Errorf("looking up %s: %w", what, err)
}

// resolveBucketInScope resolves a bucket a service key addresses and confirms
// it lies within the key's bucket scope (an empty scope admits every bucket).
func (a *Authorizer) resolveBucketInScope(ctx context.Context, log *zap.Logger, akRec accesskey.Record, prov provider.Record, tenantID did.DID, name string) (*bucket.Record, error) {
	b, err := a.resolveBucket(ctx, log, tenantID, name)
	if err != nil {
		return nil, err
	}
	if len(akRec.Buckets) > 0 && !slices.Contains(akRec.Buckets, b.ID) {
		log.Debug("rejecting bucket the access key is not scoped to", zap.String("bucket", name))
		return nil, ErrBucketNotPermitted
	}
	if err := a.assertServedBy(ctx, log, prov, b); err != nil {
		return nil, err
	}
	return b, nil
}

// resolveBucket resolves a bucket name within the tenant. A missing bucket and
// a bucket of another tenant are distinct rejections: names are global, so S3
// answers the latter with AccessDenied, and the gateway needs to tell them
// apart.
func (a *Authorizer) resolveBucket(ctx context.Context, log *zap.Logger, tenantID did.DID, name string) (*bucket.Record, error) {
	b, err := a.buckets.GetByName(ctx, name)
	if errors.Is(err, store.ErrRecordNotFound) {
		log.Debug("rejecting unknown bucket", zap.String("bucket", name))
		return nil, ErrUnknownBucket
	} else if err != nil {
		log.Error("looking up bucket", zap.Error(err))
		return nil, fmt.Errorf("looking up bucket: %w", err)
	}
	if b.Tenant != tenantID {
		log.Debug("rejecting another tenant's bucket", zap.String("bucket", name))
		return nil, ErrForeignBucket
	}
	return &b, nil
}

// assertServedBy confirms the provider handling the request is the one serving
// the bucket. It is asked after the caller's own access has been settled, so a
// caller the bucket is not scoped to learns nothing about where it lives.
func (a *Authorizer) assertServedBy(ctx context.Context, log *zap.Logger, prov provider.Record, b *bucket.Record) error {
	if b.Provider == prov.ID {
		return nil
	}
	served, err := a.providers.Get(ctx, b.Provider)
	if err != nil {
		log.Error("looking up the provider serving a bucket", zap.Stringer("bucket", b.ID), zap.Stringer("bucket_provider", b.Provider), zap.Error(err))
		return fmt.Errorf("looking up provider %s of bucket %q: %w", b.Provider, b.Name, err)
	}
	log.Debug("rejecting bucket served by another region", zap.Stringer("bucket", b.ID), zap.String("bucket_region", served.Region))
	return &BucketRegionMismatchError{Expected: served.Region, Actual: prov.Region}
}

// TenantIssuer loads the tenant's secp256k1 signing key from the vault and
// returns an issuer that signs as the tenant — used to act on the tenant's
// behalf (e.g. provisioning a bucket's space with Sprue).
func (a *Authorizer) TenantIssuer(ctx context.Context, tenantID did.DID) (ucan.Issuer, error) {
	return vault.TenantIssuer(ctx, a.secrets, tenantID)
}

// AccessKeySigner reads the access key's ed25519 private key from the vault.
func (a *Authorizer) AccessKeySigner(ctx context.Context, tenantID, accessKeyID did.DID) (multikey.Signer, error) {
	keyBytes, err := a.secrets.Read(ctx, vault.AccessKeyPath(tenantID, accessKeyID))
	if err != nil {
		return nil, fmt.Errorf("reading access key secret: %w", err)
	}
	signer, err := ed25519.Decode(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("decoding access key: %w", err)
	}
	return signer, nil
}

// EncodeSecret returns the multibase base64url secretAccessKey string the
// client signs with, for the given access key private key.
func EncodeSecret(signer multikey.Signer) (string, error) {
	secret, err := multibase.Encode(multibase.Base64url, signer.Bytes())
	if err != nil {
		return "", fmt.Errorf("encoding access key secret: %w", err)
	}
	return secret, nil
}

// resolveProvider finds the provider serving one of the regions the request is
// scoped to (the SigV4 credential-scope region, or the SigV4a region set) and
// confirms it is the invocation issuer, returning the provider record and the
// matched region. A region no provider serves is skipped: when every region is
// unserved the request names nowhere this Hilt reaches, which is a different
// answer from naming somewhere another provider serves.
func resolveProvider(ctx context.Context, providers provider.Store, regions []string, issuer did.DID) (provider.Record, string, error) {
	served := false
	for _, r := range regions {
		prov, err := providers.GetByRegion(ctx, r)
		if errors.Is(err, store.ErrRecordNotFound) {
			continue // no provider serves this region
		}
		if err != nil {
			return provider.Record{}, "", fmt.Errorf("looking up provider for region %q: %w", r, err)
		}
		if prov.ID == issuer {
			return prov, r, nil
		}
		served = true
	}
	if served {
		return provider.Record{}, "", ErrIssuerForbidden
	}
	return provider.Record{}, "", ErrRegionNotServed
}
