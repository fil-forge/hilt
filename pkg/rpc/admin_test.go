package rpc_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	htestutil "github.com/fil-forge/hilt/internal/testutil"
	"github.com/fil-forge/hilt/pkg/client/upload"
	adminprovider "github.com/fil-forge/hilt/pkg/commands/admin/provider"
	adminnodes "github.com/fil-forge/hilt/pkg/commands/admin/provider/nodes"
	"github.com/fil-forge/hilt/pkg/rpc"
	"github.com/fil-forge/hilt/pkg/store"
	delegationpostgres "github.com/fil-forge/hilt/pkg/store/delegation/postgres"
	providerpostgres "github.com/fil-forge/hilt/pkg/store/provider/postgres"
	routingcmds "github.com/fil-forge/libforge/commands/routing"
	"github.com/fil-forge/libforge/testutil"
	"github.com/fil-forge/ucantone/did"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// fakeRouting is a stub of the upload service's routing policy put, recording the
// policy and candidates it was asked to store.
type fakeRouting struct {
	err        error
	called     bool
	policy     did.DID
	candidates []did.DID
	paths      map[did.DID][]string
	level      *uint64
}

func (f *fakeRouting) PutRoutingPolicy(_ context.Context, policy did.DID, candidates map[did.DID]routingcmds.Candidate, level *uint64, _ ...upload.MethodOption) error {
	f.called = true
	f.policy = policy
	f.candidates = nil
	f.paths = map[did.DID][]string{}
	for node, c := range candidates {
		f.candidates = append(f.candidates, node)
		if len(c.Path) > 0 {
			f.paths[node] = c.Path
		}
	}
	slices.SortFunc(f.candidates, func(a, b did.DID) int { return strings.Compare(a.String(), b.String()) })
	f.level = level
	return f.err
}

// sorted returns nodes in the order fakeRouting records candidates.
func sorted(nodes []did.DID) []did.DID {
	out := slices.Clone(nodes)
	slices.SortFunc(out, func(a, b did.DID) int { return strings.Compare(a.String(), b.String()) })
	return out
}

func TestAddProvider(t *testing.T) {
	ctx := t.Context()
	serviceID := testutil.RandomDID(t)
	providerID := testutil.RandomDID(t)
	nodes := []did.DID{testutil.RandomDID(t), testutil.RandomDID(t)}

	t.Run("the service identity registers a provider and its routing policy", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers, delegations, routing := providerpostgres.New(pool), delegationpostgres.New(pool), &fakeRouting{}
		ok, err := rpc.AddProvider(ctx, zap.NewNop(), serviceID, providers, delegations, routing,
			&adminprovider.AddArguments{Provider: providerID, Region: "us-east-1", Nodes: nodes})
		require.NoError(t, err)
		require.NotNil(t, ok)

		rec, err := providers.GetByRegion(ctx, "us-east-1")
		require.NoError(t, err)
		require.Equal(t, providerID, rec.ID)
		require.NotNil(t, rec.Policy)

		// The nodes were put as the candidates of the record's policy.
		require.True(t, routing.called)
		require.Equal(t, *rec.Policy, routing.policy)
		require.Equal(t, sorted(nodes), routing.candidates)

		// The policy root (iss == sub == policy, aud == service, no expiry) proves
		// the service's authority to put the policy.
		proofs, links, err := delegations.ProofChain(ctx, serviceID, routingcmds.Put.Command, *rec.Policy)
		require.NoError(t, err)
		require.Len(t, proofs, 1)
		require.Len(t, links, 1)
		root := proofs[0]
		require.Equal(t, *rec.Policy, root.Issuer())
		require.Equal(t, *rec.Policy, root.Subject())
		require.Equal(t, serviceID, root.Audience())
		require.Nil(t, root.Expiration())
	})

	t.Run("registers a provider without nodes and without a policy", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers, routing := providerpostgres.New(pool), &fakeRouting{}
		ok, err := rpc.AddProvider(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
			&adminprovider.AddArguments{Provider: providerID, Region: "us-east-1"})
		require.NoError(t, err)
		require.NotNil(t, ok)
		require.False(t, routing.called)

		rec, err := providers.GetByRegion(ctx, "us-east-1")
		require.NoError(t, err)
		require.Nil(t, rec.Policy)
	})

	t.Run("stores no provider when the upload service rejects the policy", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers := providerpostgres.New(pool)
		routing := &fakeRouting{err: errors.New("sprue unavailable")}
		_, err := rpc.AddProvider(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
			&adminprovider.AddArguments{Provider: providerID, Region: "us-east-1", Nodes: nodes})
		require.Error(t, err)
		_, err = providers.GetByRegion(ctx, "us-east-1")
		require.ErrorIs(t, err, store.ErrRecordNotFound)
	})

	t.Run("rejects a duplicate provider or region", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers := providerpostgres.New(pool)
		routing := &fakeRouting{}
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", nil))
		_, err := rpc.AddProvider(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
			&adminprovider.AddArguments{Provider: testutil.RandomDID(t), Region: "us-east-1", Nodes: nodes})
		require.ErrorIs(t, err, rpc.ErrProviderExists)
		require.False(t, routing.called)
	})

	t.Run("rejects invalid provider arguments before issuing policy material", func(t *testing.T) {
		for name, args := range map[string]*adminprovider.AddArguments{
			"missing provider": {Region: "us-east-1", Nodes: nodes},
			"missing region":   {Provider: providerID, Nodes: nodes},
		} {
			t.Run(name, func(t *testing.T) {
				pool := htestutil.PostgresOrSkip(t)
				routing := &fakeRouting{}
				_, err := rpc.AddProvider(ctx, zap.NewNop(), serviceID, providerpostgres.New(pool), delegationpostgres.New(pool), routing, args)
				require.ErrorIs(t, err, store.ErrInvalidArgument)
				require.False(t, routing.called)
			})
		}
	})
}

func TestProviderFailureDomains(t *testing.T) {
	ctx := t.Context()
	serviceID := testutil.RandomDID(t)
	nodeA, nodeB := testutil.RandomDID(t), testutil.RandomDID(t)
	nodes := []did.DID{nodeA, nodeB}
	paths := []adminnodes.NodePath{
		{Node: nodeA, Path: []string{"us-east", "site-1", "enc-1", "disk-1"}},
		{Node: nodeB, Path: []string{"us-east", "site-1", "enc-2", "disk-1"}},
	}
	want := map[did.DID][]string{nodeA: paths[0].Path, nodeB: paths[1].Path}
	level := uint64(2)

	t.Run("add puts the paths and the level", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		routing := &fakeRouting{}
		_, err := rpc.AddProvider(ctx, zap.NewNop(), serviceID, providerpostgres.New(pool), delegationpostgres.New(pool), routing,
			&adminprovider.AddArguments{Provider: testutil.RandomDID(t), Region: "us-east-1", Nodes: nodes, Paths: paths, Level: &level})
		require.NoError(t, err)
		require.Equal(t, sorted(nodes), routing.candidates)
		require.Equal(t, want, routing.paths)
		require.Equal(t, &level, routing.level)
	})

	t.Run("nodes set puts the paths and the level", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers, routing := providerpostgres.New(pool), &fakeRouting{}
		providerID, policy := testutil.RandomDID(t), testutil.RandomDID(t)
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", &policy))
		_, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
			&adminnodes.SetArguments{Provider: providerID, Nodes: nodes, Paths: paths[:1], Level: nil})
		require.NoError(t, err)
		// A node without a path is still a candidate.
		require.Equal(t, sorted(nodes), routing.candidates)
		require.Equal(t, map[did.DID][]string{nodeA: paths[0].Path}, routing.paths)
		require.Nil(t, routing.level)
	})

	t.Run("rejects a path for an unlisted node, or two for one node", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers := providerpostgres.New(pool)
		providerID, policy := testutil.RandomDID(t), testutil.RandomDID(t)
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", &policy))

		for name, bad := range map[string][]adminnodes.NodePath{
			"unlisted":  {{Node: testutil.RandomDID(t), Path: []string{"us-east"}}},
			"two paths": {paths[0], {Node: nodeA, Path: []string{"us-west"}}},
		} {
			t.Run(name, func(t *testing.T) {
				routing := &fakeRouting{}
				_, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
					&adminnodes.SetArguments{Provider: providerID, Nodes: nodes, Paths: bad})
				require.ErrorIs(t, err, rpc.ErrInvalidPath)
				require.False(t, routing.called)

				_, err = rpc.AddProvider(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
					&adminprovider.AddArguments{Provider: testutil.RandomDID(t), Region: "eu-west-1", Nodes: nodes, Paths: bad})
				require.ErrorIs(t, err, rpc.ErrInvalidPath)
				require.False(t, routing.called)
			})
		}
	})
}

func TestSetProviderNodes(t *testing.T) {
	ctx := t.Context()
	serviceID := testutil.RandomDID(t)
	providerID := testutil.RandomDID(t)
	policy := testutil.RandomDID(t)
	nodes := []did.DID{testutil.RandomDID(t)}

	t.Run("puts the nodes as the provider's policy candidates", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers, routing := providerpostgres.New(pool), &fakeRouting{}
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", &policy))
		ok, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
			&adminnodes.SetArguments{Provider: providerID, Nodes: nodes})
		require.NoError(t, err)
		require.NotNil(t, ok)
		require.True(t, routing.called)
		require.Equal(t, policy, routing.policy)
		require.Equal(t, sorted(nodes), routing.candidates)
	})

	t.Run("issues a policy for a provider that has none", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers, delegations, routing := providerpostgres.New(pool), delegationpostgres.New(pool), &fakeRouting{}
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", nil))
		ok, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providers, delegations, routing,
			&adminnodes.SetArguments{Provider: providerID, Nodes: nodes})
		require.NoError(t, err)
		require.NotNil(t, ok)

		rec, err := providers.Get(ctx, providerID)
		require.NoError(t, err)
		require.NotNil(t, rec.Policy)
		require.True(t, routing.called)
		require.Equal(t, *rec.Policy, routing.policy)
		require.Equal(t, sorted(nodes), routing.candidates)

		proofs, _, err := delegations.ProofChain(ctx, serviceID, routingcmds.Put.Command, *rec.Policy)
		require.NoError(t, err)
		require.Len(t, proofs, 1)
		require.Equal(t, *rec.Policy, proofs[0].Subject())
	})

	t.Run("records no policy when the upload service rejects the put", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers := providerpostgres.New(pool)
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", nil))
		_, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), &fakeRouting{err: errors.New("sprue unavailable")},
			&adminnodes.SetArguments{Provider: providerID, Nodes: nodes})
		require.Error(t, err)

		rec, err := providers.Get(ctx, providerID)
		require.NoError(t, err)
		require.Nil(t, rec.Policy)
	})

	t.Run("rejects an empty node set", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers, routing := providerpostgres.New(pool), &fakeRouting{}
		require.NoError(t, providers.Add(ctx, providerID, "us-east-1", &policy))
		_, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providers, delegationpostgres.New(pool), routing,
			&adminnodes.SetArguments{Provider: providerID})
		require.ErrorIs(t, err, rpc.ErrInvalidNodes)
		require.False(t, routing.called)
	})

	t.Run("rejects an unknown provider", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		routing := &fakeRouting{}
		_, err := rpc.SetProviderNodes(ctx, zap.NewNop(), serviceID, providerpostgres.New(pool), delegationpostgres.New(pool), routing,
			&adminnodes.SetArguments{Provider: providerID, Nodes: nodes})
		require.ErrorIs(t, err, rpc.ErrProviderNotFound)
		require.False(t, routing.called)
	})
}

func TestListProviders(t *testing.T) {
	ctx := t.Context()

	t.Run("reports an empty list when no provider is registered", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		ok, err := rpc.ListProviders(ctx, zap.NewNop(), providerpostgres.New(pool), &adminprovider.ListArguments{})
		require.NoError(t, err)
		require.NotNil(t, ok.Providers)
		require.Empty(t, ok.Providers)
	})

	t.Run("reports every provider with its region and policy, ordered by DID", func(t *testing.T) {
		pool := htestutil.PostgresOrSkip(t)
		providers := providerpostgres.New(pool)
		ids := []did.DID{testutil.RandomDID(t), testutil.RandomDID(t), testutil.RandomDID(t)}
		slices.SortFunc(ids, func(a, b did.DID) int { return strings.Compare(a.String(), b.String()) })
		policy := testutil.RandomDID(t)
		// Added in reverse so the order comes from the list, not from insertion.
		require.NoError(t, providers.Add(ctx, ids[2], "eu-west-1", nil))
		require.NoError(t, providers.Add(ctx, ids[1], "us-east-1", &policy))
		require.NoError(t, providers.Add(ctx, ids[0], "ap-south-1", nil))

		ok, err := rpc.ListProviders(ctx, zap.NewNop(), providers, &adminprovider.ListArguments{})
		require.NoError(t, err)
		require.Equal(t, []adminprovider.Provider{
			{Provider: ids[0], Region: "ap-south-1"},
			{Provider: ids[1], Region: "us-east-1", Policy: &policy},
			{Provider: ids[2], Region: "eu-west-1"},
		}, ok.Providers)
	})
}
