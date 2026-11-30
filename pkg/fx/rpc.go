package fx

import (
	"context"
	"fmt"
	"net/http"

	metricssvc "github.com/fil-forge/hilt/pkg/api/service/metrics"
	"github.com/fil-forge/hilt/pkg/config"
	storepostgres "github.com/fil-forge/hilt/pkg/fx/store/postgres"
	"github.com/fil-forge/hilt/pkg/rpc"
	hiltmiddleware "github.com/fil-forge/hilt/pkg/rpc/middleware"
	"github.com/fil-forge/hilt/pkg/rpc/service/auth"
	bucketsvc "github.com/fil-forge/hilt/pkg/rpc/service/bucket"
	accesskeystore "github.com/fil-forge/hilt/pkg/store/accesskey"
	bucketstore "github.com/fil-forge/hilt/pkg/store/bucket"
	bucketpolicystore "github.com/fil-forge/hilt/pkg/store/bucketpolicy"
	delegationstore "github.com/fil-forge/hilt/pkg/store/delegation"
	"github.com/fil-forge/hilt/pkg/store/pglock"
	principalstore "github.com/fil-forge/hilt/pkg/store/principal"
	providerstore "github.com/fil-forge/hilt/pkg/store/provider"
	tenantstore "github.com/fil-forge/hilt/pkg/store/tenant"
	"github.com/fil-forge/hilt/pkg/tracing"
	"github.com/fil-forge/hilt/pkg/vault"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/libforge/taskrunner"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/did/key"
	"github.com/fil-forge/ucantone/did/resolver"
	"github.com/fil-forge/ucantone/did/web"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/server/middleware"
	"github.com/fil-forge/ucantone/validator"
	"go.uber.org/fx"
	"go.uber.org/zap"
)

// RPCModule provides the Hilt UCAN RPC server and the command handlers it
// serves, collected into the "ucanRoutes" group — or, for the commands the
// service invokes on itself, the "ucanAdminRoutes" group, and for the ones a
// provider invokes on its own authority, the "ucanProviderRoutes" group.
var RPCModule = fx.Module("rpc",
	fx.Provide(
		NewAuthorizer,
		fx.Annotate(
			NewUploadClient,
			fx.As(fx.Self()),
			fx.As(new(bucketsvc.UploadClient)),
			fx.As(new(rpc.RoutingClient)),
			fx.As(new(metricssvc.UsageSampler)),
		),
		bucketsvc.New,
		NewUCANServer,
		asUCANRoute(rpc.NewAuthorizeRequestHandler),
		asUCANRoute(rpc.NewCreateBucketHandler),
		asUCANRoute(rpc.NewDeleteBucketHandler),
		asUCANRoute(rpc.NewBucketInfoHandler),
		asUCANRoute(rpc.NewListBucketsHandler),
		asUCANRoute(rpc.NewPolicyHandler),
		asProviderUCANRoute(rpc.NewReportUsageHandler),
		asAdminUCANRoute(rpc.NewAddProviderHandler),
		asAdminUCANRoute(rpc.NewSetProviderNodesHandler),
		asAdminUCANRoute(rpc.NewListProvidersHandler),
	),
)

// NewAuthorizer builds the shared authorization service, which holds a
// request back while a change to its tenant's authority is queued or running
// on the task runner, and then reads what it decides in one snapshot of the
// database.
func NewAuthorizer(
	logger *zap.Logger,
	accessKeys accesskeystore.Store,
	tenants tenantstore.Store,
	providers providerstore.Store,
	buckets bucketstore.Store,
	principals principalstore.Store,
	policies bucketpolicystore.Store,
	delegations delegationstore.Store,
	secrets vault.Vault,
	runner *taskrunner.Runner,
	pool *storepostgres.MigratedPool,
) *auth.Authorizer {
	return auth.NewAuthorizer(logger, accessKeys, tenants, providers, buckets, principals, policies, delegations, secrets,
		auth.WithTenantChanges(runner), auth.WithSnapshots(pglock.NewSnapshots(pool.Pool)))
}

// asUCANRoute annotates a handler constructor so its result joins the
// "ucanRoutes" group consumed by the UCAN server, whose routes are served
// behind [middleware.NotSelfSigned] and [middleware.OnlySubject].
func asUCANRoute(constructor any) any {
	return fx.Annotate(constructor, fx.ResultTags(`group:"ucanRoutes"`))
}

// asAdminUCANRoute annotates a handler constructor so its result joins the
// "ucanAdminRoutes" group: the commands the service invokes on itself, whose
// invocations are issued by the service's own identity over itself as subject
// and so carry no delegation proofs. They are served behind
// [middleware.OnlyIssuer] and [middleware.OnlySubject], which is that
// shape exactly; [middleware.NotSelfSigned] would reject it.
func asAdminUCANRoute(constructor any) any {
	return fx.Annotate(constructor, fx.ResultTags(`group:"ucanAdminRoutes"`))
}

// asProviderUCANRoute annotates a handler constructor so its result joins the
// "ucanProviderRoutes" group: the commands a registered provider invokes on its
// own authority, as issuer and subject both, with the service as audience.
// They carry no delegation proofs and are served behind
// [hiltmiddleware.OnlySelfSignedByProvider]. A command belongs here only when
// all it does is record what the provider says about itself.
func asProviderUCANRoute(constructor any) any {
	return fx.Annotate(constructor, fx.ResultTags(`group:"ucanProviderRoutes"`))
}

// UCANServerParams are the dependencies for the UCAN RPC server. Handlers are
// collected from the "ucanRoutes", "ucanAdminRoutes" and "ucanProviderRoutes"
// fx groups (see RPCModule).
type UCANServerParams struct {
	fx.In
	Identity       identity.Identity   // embeds multikey.Issuer, satisfying ucan.Issuer
	Server         config.ServerConfig // supplies InsecureDIDResolution
	Providers      providerstore.Store // the callers whose did:web is resolved
	Logger         *zap.Logger
	Routes         []server.Route `group:"ucanRoutes"`
	AdminRoutes    []server.Route `group:"ucanAdminRoutes"`
	ProviderRoutes []server.Route `group:"ucanProviderRoutes"`
}

// NewUCANServer builds the ucantone UCAN RPC server with the service identity
// and registers each command handler behind its group's authorization checks:
// a command in the "ucanRoutes" group requires an invocation subjected to the
// service and issued by someone else, while an admin command
// ("ucanAdminRoutes") requires one issued by the service itself, and a provider
// command ("ucanProviderRoutes") one a registered provider issued over itself.
// The returned
// *server.HTTPServer is an http.Handler mounted on the echo server (see
// NewEchoServer).
//
// The server is configured with a DID resolver that supports did:key and
// did:web. did:web is required so the validator can verify UCANs issued by, or
// addressed to, did:web identities — including Hilt's own service identity when
// identity.service_id is a did:web. The service's own DID document is resolved
// locally (no network round-trip) via a well-known tier ahead of the cached
// HTTP resolver, which fetches a document for a registered provider only.
func NewUCANServer(p UCANServerParams) (*server.HTTPServer, error) {
	didResolver, err := newDIDResolver(p.Identity, p.Providers, p.Server.InsecureDIDResolution, p.Logger)
	if err != nil {
		return nil, err
	}

	srv := server.NewHTTP(p.Identity,
		server.WithValidationOptions(
			validator.WithDIDResolver(didResolver),
		),
		server.WithEventListener(tracing.SpanNamer{}),
	)
	routes := middleware.Apply(p.Routes,
		hiltmiddleware.LogRejections(p.Logger),
		middleware.NotSelfSigned(),
		middleware.OnlySubject(p.Identity.DID()),
	)
	// The admin commands are the ones the service invokes on itself: self-signed
	// by definition, and safe because only the service's key can issue them. The
	// subject is still pinned to the service, so an admin command only ever acts
	// on the service's own authority.
	routes = append(routes, middleware.Apply(p.AdminRoutes,
		hiltmiddleware.LogRejections(p.Logger),
		middleware.OnlyIssuer(p.Identity.DID()),
		middleware.OnlySubject(p.Identity.DID()),
	)...)
	// The provider commands are self-signed too, by a provider over itself. The
	// subject is the provider, so the invocation claims nothing of the service's
	// authority: the service acts on it because it knows the issuer.
	routes = append(routes, middleware.Apply(p.ProviderRoutes,
		hiltmiddleware.LogRejections(p.Logger),
		hiltmiddleware.OnlySelfSignedByProvider(func(ctx context.Context, id did.DID) error {
			_, err := p.Providers.Get(ctx, id)
			return err
		}),
	)...)
	// The invocation span wraps the authorization checks too, so a rejected
	// invocation shows as a failure receipt on it.
	for _, r := range routes {
		srv.HandleBatch(r.Command, tracing.Handler(r.Command, r.Handler))
	}
	return srv, nil
}

// newDIDResolver builds the DID resolver used to validate UCANs on the RPC
// server. did:web documents are fetched over HTTPS unless insecure is set, in
// which case they are fetched over HTTP (development only). The did:web
// resolver caches the documents it fetches: for the max-age the response
// gives, or five minutes when it gives none.
//
// A did:web is whatever the caller wrote as a token's issuer, and it is
// resolved before the token's signature is checked. Only the service's own
// DID and those of the registered providers are resolved; any other did:web
// is refused before the cache or the network is reached.
func newDIDResolver(id identity.Identity, providers providerstore.Store, insecure bool, logger *zap.Logger) (resolver.ByMethod, error) {
	webResolverOpts := []web.Option{web.WithTransport(tracing.Transport(http.DefaultTransport))}
	if insecure {
		logger.Warn("insecure DID resolution enabled: did:web will be resolved over HTTP instead of HTTPS; this should only be used for development purposes")
		webResolverOpts = append(webResolverOpts, web.WithInsecure(true))
	}
	webResolver, err := web.NewResolver(webResolverOpts...)
	if err != nil {
		return nil, fmt.Errorf("creating did:web resolver: %w", err)
	}

	selfDoc, err := id.DIDDocument()
	if err != nil {
		return nil, fmt.Errorf("creating DID document for service identity: %w", err)
	}

	return resolver.ByMethod{
		"key": key.Resolver,
		"web": resolver.Tiered{
			resolver.WellKnown{id.DID(): selfDoc},
			newProviderResolver(providers, webResolver, logger),
		},
	}, nil
}
