package rpc

import (
	"context"
	"errors"
	"fmt"

	"github.com/fil-forge/hilt/pkg/client/upload"
	adminprovider "github.com/fil-forge/hilt/pkg/commands/admin/provider"
	adminnodes "github.com/fil-forge/hilt/pkg/commands/admin/provider/nodes"
	"github.com/fil-forge/hilt/pkg/store"
	delegationstore "github.com/fil-forge/hilt/pkg/store/delegation"
	providerstore "github.com/fil-forge/hilt/pkg/store/provider"
	routingcmds "github.com/fil-forge/libforge/commands/routing"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/ucantone/binding"
	"github.com/fil-forge/ucantone/did"
	ucanerrors "github.com/fil-forge/ucantone/errors"
	"github.com/fil-forge/ucantone/multikey"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"go.uber.org/zap"
)

// Error names for the admin commands' known rejections, exported so callers can
// match on the stable Name() of a serialized failure.
const (
	ProviderExistsErrorName   = "ProviderExists"
	ProviderNotFoundErrorName = "ProviderNotFound"
	InvalidNodesErrorName     = "InvalidNodes"
	InvalidPathErrorName      = routingcmds.InvalidPathErrorName
)

// Known rejections returned by the admin handlers.
var (
	// ErrProviderExists is returned when a provider is already registered for the
	// given DID or region.
	ErrProviderExists = ucanerrors.New(ProviderExistsErrorName, "a provider is already registered for this DID or region")
	// ErrProviderNotFound is returned when no provider is registered for the given
	// DID.
	ErrProviderNotFound = ucanerrors.New(ProviderNotFoundErrorName, "no provider is registered for this DID")
	// ErrInvalidNodes is returned when a provider's node set is empty.
	ErrInvalidNodes = ucanerrors.New(InvalidNodesErrorName, "at least one storage node is required")
	// ErrInvalidPath is returned when a failure domain path names a node the
	// provider does not list, or a node is given two paths. The upload service
	// answers with the same name when a path does not reach the level.
	ErrInvalidPath = ucanerrors.New(InvalidPathErrorName, "a failure domain path must name one listed storage node, once")
)

// RoutingClient is the subset of the upload service (Sprue) the admin commands
// need: putting a routing policy's candidate set, each candidate with its
// failure domain path if it has one, and the level stripes are spread across,
// nil for none. It is satisfied by [*upload.Client].
type RoutingClient interface {
	PutRoutingPolicy(ctx context.Context, policy did.DID, candidates map[did.DID]routingcmds.Candidate, level *uint64, opts ...upload.MethodOption) error
}

// NewAddProviderHandler handles /admin/provider/add — register a regional provider
// (DID + region, optionally with the storage nodes it operates). It is an admin
// command: the route is served behind middleware.OnlyIssuer and
// middleware.OnlySubject, so only an invocation issued by the service's own
// identity over itself reaches it (and it carries no delegation proofs, the
// subject being the service).
func NewAddProviderHandler(logger *zap.Logger, id identity.Identity, providers providerstore.Store, delegations delegationstore.Store, uploads RoutingClient) server.Route {
	log := logger.With(zap.Stringer("command", adminprovider.Add.Command))
	return adminprovider.Add.Route(func(req *binding.Request[*adminprovider.AddArguments], res *binding.Response[*adminprovider.AddOK]) error {
		ok, err := AddProvider(req.Context(), log, id.DID(), providers, delegations, uploads, req.Task().Arguments())
		if err != nil {
			log.Error("add provider failed", zap.Error(err))
			return adminFailure(res, err)
		}
		return res.SetSuccess(ok)
	})
}

// AddProvider registers a provider. Its route admits only the service identity,
// as both issuer and subject (middleware.OnlyIssuer and middleware.OnlySubject,
// applied in pkg/fx).
//
// When nodes are given, the provider's routing policy is issued and the nodes are
// put as its candidates on the upload service before the provider record is
// stored. The record goes last: the provider store has no delete, and an orphaned
// root delegation or upload-service policy that no record references is inert.
// Without nodes the provider is stored with no policy and its buckets use default
// routing until nodes are set.
//
// It is factored out of the handler so it can be unit tested without constructing
// a UCAN invocation.
func AddProvider(ctx context.Context, logger *zap.Logger, serviceID did.DID, providers providerstore.Store, delegations delegationstore.Store, uploads RoutingClient, args *adminprovider.AddArguments) (*adminprovider.AddOK, error) {
	// Validate the arguments and check for an existing registration before any
	// policy material is issued or sent to the upload service.
	if args.Provider == did.Undef {
		return nil, fmt.Errorf("provider ID is required: %w", store.ErrInvalidArgument)
	}
	if args.Region == "" {
		return nil, fmt.Errorf("provider region is required: %w", store.ErrInvalidArgument)
	}
	if _, err := providers.Get(ctx, args.Provider); err == nil {
		return nil, fmt.Errorf("%w: provider %s region %q", ErrProviderExists, args.Provider, args.Region)
	} else if !errors.Is(err, store.ErrRecordNotFound) {
		return nil, fmt.Errorf("checking provider: %w", err)
	}
	if _, err := providers.GetByRegion(ctx, args.Region); err == nil {
		return nil, fmt.Errorf("%w: provider %s region %q", ErrProviderExists, args.Provider, args.Region)
	} else if !errors.Is(err, store.ErrRecordNotFound) {
		return nil, fmt.Errorf("checking provider region: %w", err)
	}

	candidates, err := policyCandidates(args.Nodes, args.Paths)
	if err != nil {
		return nil, err
	}

	var policy *did.DID
	if len(args.Nodes) > 0 {
		policyID, err := issuePolicy(ctx, serviceID, delegations)
		if err != nil {
			return nil, err
		}
		if err := setPolicyNodes(ctx, uploads, delegations, policyID, candidates, args.Level); err != nil {
			return nil, err
		}
		policy = &policyID
	}

	if err := providers.Add(ctx, args.Provider, args.Region, policy); err != nil {
		if errors.Is(err, store.ErrRecordExists) {
			return nil, fmt.Errorf("%w: provider %s region %q", ErrProviderExists, args.Provider, args.Region)
		}
		return nil, fmt.Errorf("adding provider: %w", err)
	}
	log := logger.With(
		zap.Stringer("provider", args.Provider),
		zap.String("region", args.Region),
		zap.Int("nodes", len(args.Nodes)),
	)
	if policy != nil {
		log = log.With(zap.Stringer("policy", *policy))
	}
	log.Info("added provider")
	return &adminprovider.AddOK{}, nil
}

// NewSetProviderNodesHandler handles /admin/provider/nodes/set — replace the
// storage nodes a registered provider operates. It is an admin command: only an
// invocation issued by the service's own identity is accepted.
func NewSetProviderNodesHandler(logger *zap.Logger, id identity.Identity, providers providerstore.Store, delegations delegationstore.Store, uploads RoutingClient) server.Route {
	log := logger.With(zap.Stringer("command", adminnodes.Set.Command))
	return adminnodes.Set.Route(func(req *binding.Request[*adminnodes.SetArguments], res *binding.Response[*adminnodes.SetOK]) error {
		ok, err := SetProviderNodes(req.Context(), log, id.DID(), providers, delegations, uploads, req.Task().Arguments())
		if err != nil {
			log.Error("set provider nodes failed", zap.Error(err))
			return adminFailure(res, err)
		}
		return res.SetSuccess(ok)
	})
}

// SetProviderNodes replaces the candidates of a registered provider's routing
// policy on the upload service, issuing the policy first if the provider has
// none. Hilt stores no node list itself: the upload service holds the policy's
// candidate set.
func SetProviderNodes(ctx context.Context, logger *zap.Logger, serviceID did.DID, providers providerstore.Store, delegations delegationstore.Store, uploads RoutingClient, args *adminnodes.SetArguments) (*adminnodes.SetOK, error) {
	if args.Provider == did.Undef {
		return nil, fmt.Errorf("provider ID is required: %w", store.ErrInvalidArgument)
	}
	if len(args.Nodes) == 0 {
		return nil, ErrInvalidNodes
	}
	candidates, err := policyCandidates(args.Nodes, args.Paths)
	if err != nil {
		return nil, err
	}
	rec, err := providers.Get(ctx, args.Provider)
	if errors.Is(err, store.ErrRecordNotFound) {
		return nil, fmt.Errorf("%w: %s", ErrProviderNotFound, args.Provider)
	} else if err != nil {
		return nil, fmt.Errorf("looking up provider: %w", err)
	}
	if rec.Policy == nil {
		// Issue the policy and put its candidates before recording it on the
		// provider, so a failure leaves only inert orphans (see AddProvider).
		policyID, err := issuePolicy(ctx, serviceID, delegations)
		if err != nil {
			return nil, err
		}
		if err := setPolicyNodes(ctx, uploads, delegations, policyID, candidates, args.Level); err != nil {
			return nil, err
		}
		if err := providers.SetPolicy(ctx, args.Provider, policyID); err != nil {
			return nil, fmt.Errorf("recording provider policy: %w", err)
		}
		rec.Policy = &policyID
	} else if err := setPolicyNodes(ctx, uploads, delegations, *rec.Policy, candidates, args.Level); err != nil {
		return nil, err
	}
	logger.Info("set provider nodes",
		zap.Stringer("provider", args.Provider),
		zap.Stringer("policy", *rec.Policy),
		zap.Int("nodes", len(args.Nodes)),
	)
	return &adminnodes.SetOK{}, nil
}

// NewListProvidersHandler handles /admin/provider/list — report every registered
// regional provider with its region and routing policy. It is an admin command:
// only an invocation issued by the service's own identity is accepted.
func NewListProvidersHandler(logger *zap.Logger, id identity.Identity, providers providerstore.Store) server.Route {
	log := logger.With(zap.Stringer("command", adminprovider.List.Command))
	return adminprovider.List.Route(func(req *binding.Request[*adminprovider.ListArguments], res *binding.Response[*adminprovider.ListOK]) error {
		ok, err := ListProviders(req.Context(), log, providers, req.Task().Arguments())
		if err != nil {
			log.Error("list providers failed", zap.Error(err))
			return adminFailure(res, err)
		}
		return res.SetSuccess(ok)
	})
}

// ListProviders reports every registered provider, ordered by DID as the store
// returns them.
func ListProviders(ctx context.Context, logger *zap.Logger, providers providerstore.Store, _ *adminprovider.ListArguments) (*adminprovider.ListOK, error) {
	recs, err := providers.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing providers: %w", err)
	}
	// Never nil, so an empty result encodes as an empty array.
	out := make([]adminprovider.Provider, 0, len(recs))
	for _, rec := range recs {
		out = append(out, adminprovider.Provider{Provider: rec.ID, Region: rec.Region, Policy: rec.Policy})
	}
	logger.Debug("listed providers", zap.Int("providers", len(out)))
	return &adminprovider.ListOK{Providers: out}, nil
}

// issuePolicy creates a routing policy: a fresh ed25519 key whose DID is the
// policy DID delegates top authority over itself to the service (a non-expiring
// root, stored in the delegation store) and is then discarded. The delegation is
// the service's proof for every later put on the policy.
func issuePolicy(ctx context.Context, serviceID did.DID, delegations delegationstore.Store) (did.DID, error) {
	policySigner, err := ed25519.Generate()
	if err != nil {
		return did.Undef, fmt.Errorf("generating policy key: %w", err)
	}
	policyID := policySigner.KeyDID()
	root, err := delegation.Delegate(multikey.NewIssuer(policyID, policySigner), serviceID, policyID, command.Top(), delegation.WithNoExpiration())
	if err != nil {
		return did.Undef, fmt.Errorf("issuing policy root delegation: %w", err)
	}
	if err := delegations.PutBatch(ctx, []ucan.Delegation{root}); err != nil {
		return did.Undef, fmt.Errorf("storing policy root delegation: %w", err)
	}
	return policyID, nil
}

// setPolicyNodes puts nodes as the candidate set of the routing policy on the
// upload service. The invocation is issued by the service identity (the upload
// client's default issuer) and proven by the policy root delegation held in the
// delegation store.
func setPolicyNodes(ctx context.Context, uploads RoutingClient, delegations delegationstore.Store, policy did.DID, candidates map[did.DID]routingcmds.Candidate, level *uint64) error {
	if err := uploads.PutRoutingPolicy(ctx, policy, candidates, level, upload.WithProofs(delegations)); err != nil {
		return fmt.Errorf("putting routing policy %s: %w", policy, err)
	}
	return nil
}

// policyCandidates returns the candidate set for nodes, each with its path
// from paths if it has one. It fails with [ErrInvalidPath] when a path names
// a node that is not listed, or a node has two paths. Whether the paths reach
// the policy's level is the upload service's check.
func policyCandidates(nodes []did.DID, paths []adminnodes.NodePath) (map[did.DID]routingcmds.Candidate, error) {
	candidates := make(map[did.DID]routingcmds.Candidate, len(nodes))
	for _, n := range nodes {
		candidates[n] = routingcmds.Candidate{}
	}
	seen := make(map[did.DID]struct{}, len(paths))
	for _, p := range paths {
		if _, listed := candidates[p.Node]; !listed {
			return nil, fmt.Errorf("%w: %s is not a listed node", ErrInvalidPath, p.Node)
		}
		if _, dup := seen[p.Node]; dup {
			return nil, fmt.Errorf("%w: %s has two paths", ErrInvalidPath, p.Node)
		}
		seen[p.Node] = struct{}{}
		candidates[p.Node] = routingcmds.Candidate{Path: p.Path}
	}
	return candidates, nil
}
