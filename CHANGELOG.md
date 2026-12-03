# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

<!-- preserve the following to copy/paste on new releases -->
<!-- ## [unreleased] -->
<!-- ### Added -->
<!-- ### Changed -->
<!-- ### Deprecated -->
<!-- ### Removed -->
<!-- ### Fixed -->
<!-- ### Security -->

## [unreleased]
### Added
* #1946 Support for Django 6.1. The PostgreSQL, MySQL and Oracle CI checks move from Django 6.0
  to 6.1, so they now cover Django 5.2 and 6.1.
* #1902 ID Tokens can carry the `acr` claim (OpenID Connect Core 1.0 §2), reported by the new
  `OAuth2Validator.get_acr(request)` hook. It is called at the authorization endpoint, where
  `request.user` is the session user and `request.acr_values` holds the client's `acr_values`, and
  its value is stored on the grant (new `acr` field, migration `0031`) for the ID Token issued at
  code exchange. The default returns `None`, so the claim is left out as before. `acr_values` is now
  kept through the consent form. The new `OIDC_ACR_VALUES_SUPPORTED` setting publishes
  `acr_values_supported` in discovery. Swapped grant models need a migration for the new field.
* #1899 New `CLIENT_ASSERTION_JWKS_FETCHER` setting: the import path of the class that fetches a
  `private_key_jwt` client's `jwks_uri` (RFC 7523), so the fetch can go through an egress proxy or
  follow site-specific policy, as `CIMD_METADATA_FETCHER` already allows for CIMD. The default,
  `SafeJWKSFetcher`, makes the same SSRF-hardened fetch as before; key filtering, caching, the failure
  backoff and the refetch limit still apply to whatever a replacement returns. The new "Custom outbound
  fetchers" section of the docs lists what a replacement must keep doing to stay SSRF-safe, and
  `oauth2_provider.core.safe_fetch.read_json_document()` exposes the default's response checks for reuse.
* #1897 Request objects (OpenID Connect Core 1.0 section 6), behind the new
  `OIDC_REQUEST_OBJECTS_ENABLED` setting (off by default). The authorization endpoint accepts a
  request object by value in `request` or by reference in `request_uri`, unsigned or signed with an
  algorithm in the new `OIDC_REQUEST_OBJECT_SIGNING_ALGS` (RS, PS and ES families) and verified
  against the client's `client_jwks` or `client_jwks_uri`, and assembles the request from it and
  the query parameters, the request object's values winning (section 6.3.3). The assembled request
  is validated, kept on the server in the stored authorization request store, and the endpoint
  redirects back to itself with only `client_id` and a single-use `request_uri` reference, so its
  parameters never enter the browser URL and a request object is resolved once; the new
  `OIDC_REQUEST_OBJECT_STORE_LIFETIME_SECONDS` (default 60) bounds how long a user who is not
  logged in has to register, while logging in has to finish within
  `PAR_REQUEST_URI_LIFETIME_SECONDS`. A `request_uri` is fetched SSRF-safely by the
  fetcher configured as `OIDC_REQUEST_URI_FETCHER`, bounded by
  `OIDC_REQUEST_URI_FETCH_TIMEOUT_SECONDS`, `OIDC_REQUEST_URI_MAX_SIZE`,
  `OIDC_REQUEST_URI_MAX_CONCURRENT_FETCHES` and `OIDC_REQUEST_URI_FAILURE_BACKOFF_SECONDS`.
  Invalid request objects are answered with `invalid_request_object`, or `invalid_request_uri` when
  passed by reference (section 3.1.2.6). Applications gain the OpenID Connect Dynamic Client
  Registration `request_uris` and `request_object_signing_alg` fields (migration `0030`; the
  migration skips a swapped Application model: run `makemigrations` for your app to add the
  fields), which Dynamic Client Registration and CIMD map while the setting is on; a client that
  registers `request_uris` may only use those. With the setting on, both discovery documents
  publish `request_parameter_supported` and `request_uri_parameter_supported` as `true`,
  `request_object_signing_alg_values_supported` and `require_request_uri_registration`. Encrypted
  request objects, and request objects at the PAR endpoint, are not supported.
* #1896 Dynamic Client Registration (RFC 7591) and its RFC 7592 management endpoint now accept
  `post_logout_redirect_uris` (OpenID Connect RP-Initiated Logout 1.0 §3.1), store them on the
  application, and return them in registration, read and update responses. A PUT that omits the field
  clears it. An entry that is empty or contains whitespace is refused, as are entries
  `Application.clean()` refuses (see Changed).
* #1013 The authorization endpoint supports the OpenID Connect `max_age` parameter (OpenID Connect
  Core 1.0 §3.1.2.1). When the login that authenticated the user's current browser session is older
  than `max_age` seconds, the user is sent to log in again; `max_age=0` is treated as
  `prompt=login`. Each login is recorded in the Django session it authenticated, with its time and
  an identifier, when Django's `login()` runs, so a login in another browser does not count; a
  session authenticated before this was recorded is asked to log in. The login the endpoint asked
  for satisfies `max_age`, so it does not loop, and coming back without logging in gets
  `login_required`. `prompt=none` gets `login_required` instead of a login page; a value that is not
  a non-negative integer, or a repeated `prompt` or `max_age`, gets `invalid_request`, at the
  authorization and PAR endpoints. `max_age` is read from pushed authorization requests too. The ID
  Token's `auth_time` is still taken from the user's `last_login`, which every session of the
  account shares, so it can report a login made in another browser. The `oidcc-max-age-1`
  conformance module now passes in the Basic, Implicit and Hybrid plans.
* #1898 Signed UserInfo responses (OpenID Connect Core 1.0 §5.3.2). An application whose new
  `userinfo_signed_response_alg` field is `RS256` receives the UserInfo response as a JWT
  (`Content-Type: application/jwt`) signed with the active `OIDC_RSA_PRIVATE_KEY`, carrying `iss`,
  `aud` (its `client_id`) and `iat` besides the user's claims, plus `exp` when the new
  `OIDC_USERINFO_JWT_EXPIRE_SECONDS` setting is set. Clients can register the field through Dynamic
  Client Registration and Client ID Metadata Documents, and discovery advertises
  `userinfo_signing_alg_values_supported`, whenever the server can sign them. The response is shaped
  by the new `OAuth2Validator.finalize_userinfo_response(claims, request)` hook, so
  `get_userinfo_claims` overrides keep returning a dict. New system checks: `oauth2_provider.I001`
  reports when an RSA key is configured but the server or validator class cannot sign UserInfo, and
  `oauth2_provider.E007` reports an invalid `OIDC_USERINFO_JWT_EXPIRE_SECONDS`. Swapped application
  models need a migration for the new field. Encrypted UserInfo responses are not supported.
* #1882 New `OIDC_COMPLIANT_SCOPE_CLAIMS` setting. When `True`, the claims requested by the
  `profile`, `email`, `address` and `phone` scope values are returned from the UserInfo endpoint
  and left out of the ID Token whenever an access token is issued, and are put in the ID Token only
  for `response_type=id_token` (OpenID Connect Core 1.0 §5.4). The default `False` keeps returning
  them in both; it is scheduled to change to `True` in 4.0. The scope values affected are listed in
  `OAuth2Validator.oidc_userinfo_only_scopes`.
* #1901 New `OIDC_CLAIMS_PARAMETER_ENABLED` setting (default `False`) that honours the OpenID
  Connect `claims` request parameter (OpenID Connect Core 1.0 §5.5). Individual claims requested
  for the ID Token or UserInfo are added to the scope-derived ones, limited to what the validator
  supplies; a claim whose value doesn't match a requested `value`/`values` is left out, a
  mismatched `sub` value (ID Token or UserInfo) fails the authorization with `login_required`, an
  essential `acr` requested with `value`/`values` that `get_acr()` does not meet fails it with
  `unmet_authentication_requirements`, and a malformed `claims` value is refused with
  `invalid_request`. The requested claims the validator can supply are listed on the consent page
  (`requested_claims`); the consent form posts back a signed copy of the request
  (`claims_request`, which custom templates must keep), so the posted claims can only drop entries
  (partial consent). `approval_prompt=auto` asks again for newly requested claims, and the new
  `OAuth2Validator.get_requested_claims` hook narrows what a client may request. A new
  `AccessToken.claims` field (migration `0032`) keeps the request for the UserInfo endpoint and
  refreshes; swapped access token models need a migration for it. Discovery publishes
  `claims_parameter_supported`.
* An `openid-conformance-suite` CI job and `tox -e openid-conformance-suite` environment
  (`tests/openid-conformance-suite/`) that run the OpenID Foundation conformance suite against the
  `tests/app/idp` demo provider in Docker: the Config, Basic, Implicit, Hybrid, Dynamic and
  RP-Initiated Logout OP certification plans, with static and RFC 7591 dynamically registered
  clients, one CI matrix entry per plan, the suite version pinned and accepted deviations recorded
  in per-plan expected-failures files. Each plan's known gaps are recorded as a baseline
  (`tests/openid-conformance-suite/baseline.py` regenerates it), so any conformance regression
  fails CI.
* #1845 CIMD clients can use `private_key_jwt` client authentication (RFC 7523) by publishing an
  inline `jwks` or an HTTPS `jwks_uri` in their Client ID Metadata Document; they are stored as
  confidential applications with that key source, and must use the authorization code grant.
  `none` is still always accepted; `private_key_jwt` is accepted only on a server that advertises
  it in `OAUTH2_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED` and, with OpenID Connect enabled, in
  `OIDC_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED` too, since a client may pick its method from either
  discovery document. Any other server refuses a `private_key_jwt` document, as it did before, and
  will not load a client already stored with that method, so the client can obtain no new tokens
  there, by refreshing or otherwise; access tokens already issued to it stay valid until they expire
  or are revoked. A fetch refused this way arms a backoff scoped to the node's policy rather than
  the CIMD failure backoff the nodes share, so refetches are bounded without blocking nodes with a
  different policy or outliving a policy change. The method is recorded in the application's
  `token_endpoint_auth_method` field. A refetched document replaces the stored method and key
  source, so keys rotate and a client can move between `none` and `private_key_jwt` without leaving
  stale key material behind; each such change is logged at `INFO`.
  Being confidential, a `private_key_jwt` CIMD client keeps the default `can_introspect=True` and so
  can introspect by authenticating with a client assertion, which a public client cannot (see #1451
  under Security). Where anyone can host a metadata document (CIMD with no host allowlist), anyone
  can therefore get a client that introspects; see "Introspection when registration is open" in
  `docs/resource_server.rst` for turning the flag off as such clients are first seen. See
  `docs/cimd.rst`.
* #1730 A `cleardcrapplications` management command that deletes DCR-registered applications
  (`registration_source="dcr"`) which hold no live tokens or grants and were last registered or
  modified at least `--min-unmodified-days` days ago (default 7). DCR clients that re-register
  without deregistering leave behind tokenless "ghost" applications; the command reclaims that storage, batching its locked
  liveness-check-and-delete like `clearcimdapplications`. The RFC 7592 registration access token an
  application is issued at registration does not count as a live token.
* #984 New throttle classes for the Django REST Framework and Django Ninja integrations,
  `OAuth2ClientRateThrottle` and `OAuth2UserOrClientRateThrottle`, that key rate limits on the
  OAuth2 credentials a request was made with. A `client_credentials` token has no user, so the
  per-user throttles those frameworks ship with fall through to keying machine-to-machine clients
  by IP address, putting every client behind a shared egress address into one bucket; these key on
  the client application instead. Buckets are keyed on primary keys rather than on the token, so
  rotating a token does not reset the limit. See "Throttling" in the Django REST Framework and
  Django Ninja documentation.
* #1384 New `APPLICATION_FORM_CLASS` setting naming the `ModelForm` the built-in application
  registration and update views use. Pointing it at a subclass of `ApplicationForm` that declares
  its own `Meta.fields` (or `Meta.exclude`) is how the extra fields of a swapped application model
  get onto those views, which previously rendered a hard-coded field list only. The form is rebound
  to the configured application model, and the default field set is unchanged. `ApplicationUpdate`
  now pins the application owner to the request user, so a configured form that exposes `user`
  cannot turn the update view into an ownership transfer. The views now honour `form_class` set on a
  subclass, used verbatim as in Django's generic views. `ApplicationOwnerIsUserMixin` no longer
  sets `fields = "__all__"`; a custom form view built on it should compose `ApplicationFormMixin`
  or set `fields` / `form_class` itself. See "Showing custom Application fields on the
  registration form" in the advanced topics documentation.
* #483 `ACCESS_TOKEN_EXPIRE_SECONDS` now accepts a `datetime.timedelta`, or a callable taking the
  oauthlib request and returning a number of seconds or a `timedelta`, in addition to a plain number
  of seconds. This makes the access token lifetime vary per client, grant type, scope or session
  without subclassing anything -- the callable may also be given as a dotted import path. The
  resolved value drives both the `expires_in` in the token response and the stored
  `AccessToken.expires`, and a misconfigured static value is reported at startup as
  `oauth2_provider.E006`. See "Varying the access token lifetime per request" in the advanced topics
  documentation.
* #490 Pluggable registration-time URI validation. Two new settings, `REDIRECT_URI_VALIDATOR` and
  `ALLOWED_ORIGIN_VALIDATOR`, name a factory called with the application that returns the validator
  `Application.clean()` applies to each `redirect_uris` / `allowed_origins` entry, and the matching
  `Application.get_redirect_uri_validator()` / `get_allowed_origin_validator()` methods can be
  overridden on a swapped application model for per-application policy. This makes redirect-uri
  policy that a static scheme list cannot express -- schemes held in the database, a blacklist, or a
  scheme accepted only after review, as RFC 8252 native apps tend to need -- possible without
  swapping the application model. Defaults are unchanged, and the hooks gate only what may be
  stored: request-time matching remains exact per RFC 9700 section 2.1, and `get_allowed_schemes()`
  still gates the redirect scheme independently. See `docs/advanced_topics.rst`.
* #1762 RFC 7523 JWT client authentication (`private_key_jwt` / `client_secret_jwt`) at the token, introspection and
  revocation endpoints. Applications gain `token_endpoint_auth_method`, `client_jwks` and `client_jwks_uri` fields
  (deployments with a swapped/custom Application model must add an equivalent migration); remote JWK Sets are fetched
  with the same SSRF hardening as CIMD and cached. Includes a public `oauth2_provider.client.make_client_assertion()`
  helper for apps acting as OAuth clients, optional `private_key_jwt` authentication to a remote introspection endpoint
  (`RESOURCE_SERVER_INTROSPECTION_JWT_*` settings), Dynamic Client Registration support for both methods with
  `jwks`/`jwks_uri` metadata, and `*_auth_signing_alg_values_supported` advertisement in the discovery documents.
  Note that `client_secret_jwt` requires the client secret to be stored unhashed (it is the HMAC key), like HS256.
  An assertion whose `kid` matches no cached key triggers a cache-bypassing refetch of the `jwks_uri` at most once per
  `CLIENT_ASSERTION_JWKS_REFETCH_INTERVAL_SECONDS` (default 60; `0` or `None` disables it), so clients must publish a
  new key at least that long before signing with it. `client_jwks` refuses symmetric (`oct`) keys, and a fetched
  `client_jwks_uri` set skips them along with private keys, so `private_key_jwt` never verifies an assertion with a
  shared secret, even on a server that lists `HS256` in `CLIENT_ASSERTION_PRIVATE_KEY_JWT_ALGS`.
* #657 `REQUIRE_FORM_ENCODED_REQUEST_BODY`, an opt-in setting that makes the endpoints that take the
  parameters comprising the request in an `application/x-www-form-urlencoded` body -- token
  (RFC 6749 §4.1.3, §4.3.2, §4.4.2 and §6), revocation (RFC 7009 §2.1), introspection
  (RFC 7662 §2.1), device authorization (RFC 8628 §3.1) and PAR (RFC 9126 §2.1) -- answer
  `415 Unsupported Media Type` to a POST sent with any other media type, instead of reaching the
  view with no parameters at all and reporting a misleading error about a parameter the client did
  send (a JSON token request is currently rejected as `unsupported_grant_type`). Defaults to
  `False`, so nothing changes until you opt in; note that turning it on also rejects
  `multipart/form-data` bodies, which no specification permits here but Django parses into
  `request.POST` -- including from Django's own test client, whose `client.post(url, data={...})`
  sends multipart unless a `content_type` is passed. Combining it with the deprecated
  `JSONOAuthLibCore` backend rejects every request before the backend can parse it, which a new
  system check (`oauth2_provider.E006`) reports.
* #1816 A system check (`oauth2_provider.W012`) that warns when
  `REFRESH_TOKEN_REUSE_PROTECTION` is enabled while `ROTATE_REFRESH_TOKEN` is disabled.
  Replay is detected by recognizing a token a previous rotation superseded, so without
  rotation the protection never fires — a pairing `docs/settings.rst` already documented but
  nothing enforced.
* Support for OAuth 2.0 Pushed Authorization Requests (PAR, RFC 9126). A new `par/` endpoint
  (`PushedAuthorizationRequestView`) lets clients push authorization request parameters over an
  authenticated back channel in exchange for a single-use `request_uri`, stored on the swappable
  `StoredAuthorizationRequest` model (`OAUTH2_PROVIDER_STORED_AUTHORIZATION_REQUEST_MODEL`).
  Enforcement can be required server-wide via
  `REQUIRE_PUSHED_AUTHORIZATION_REQUESTS` or per client via the application's
  `require_pushed_authorization_requests` field, and the endpoint is advertised in the RFC 8414
  metadata document. See `docs/pushed_authorization_requests.rst`.
* #1782 Native CORS support on the OIDC UserInfo endpoint, as OpenID Connect Core 1.0 section 5.3
  recommends: `/o/userinfo/` now answers the CORS preflight `OPTIONS` request and sends
  `Access-Control-Allow-Origin: *` on its responses (error responses included), so browser-based
  clients can call it cross-origin without bolting on CORS middleware. The origin cannot be scoped
  to the application's `allowed_origins` because a preflight carries no access token; the wildcard is
  safe because claims are still only released to a caller holding a valid one, and
  `Access-Control-Allow-Credentials` is never sent. Set the new `OIDC_USERINFO_CORS_ENABLED` setting
  to `False` to opt out.
* #1756 A `manage.py check --deploy` warning (`oauth2_provider.W013`) for entries in
  `OAUTH2_RESPONSE_TYPES_SUPPORTED` / `OIDC_RESPONSE_TYPES_SUPPORTED` that the authorization
  endpoint can never serve, because the configured server registers them in no ordering of their
  values. Such an entry is advertised by discovery but never served as advertised -- with the stock
  validator it is rejected with `unsupported_response_type`, or with `unauthorized_client` when
  the entry contains `code`. A permutation of a registered value, such as `"token id_token"`, is
  served (#1915) and not reported. Entries that `COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT` already
  drops from discovery are not reported either.
* #1843 Oracle Database 23ai (Free) is now covered by CI on Django 5.2 and 6.0, via the
  `py312-dj52-ora23`, `py314-dj60-ora23` and `migrations-dj{52,60}-ora23` tox environments and
  `docker-compose.oracle.yml`. See "Standalone backend DB checks" in the contributing
  documentation to run them locally.
* #1451 `Application.can_introspect`, an opt-out capability that lets an application call the token
  introspection endpoint (RFC 7662); see the Security entry below for how it is enforced. It
  defaults to `True`, every way of creating an application keeps that default (the admin, code,
  `createapplication`, the self-service registration view, DCR and CIMD), and it is editable (and
  filterable) in the Django admin only; it is not client metadata, so DCR and CIMD cannot set or
  change it. Migration `0026_application_can_introspect` adds it with the default `True`. The
  migration skips a swapped Application model: run `makemigrations` for your app to add the field
  (no data step is needed). The `createapplication` management command gains
  `--can-introspect`/`--no-can-introspect`. `OAuthLibCore` gains `authenticate_client_request()`,
  which returns the oauthlib request (and so the authenticated client) alongside the result of
  `authenticate_client()`, and records the authenticated client on the Django request; its
  `authenticate_client()` delegates to it. See "Who may introspect" in `docs/resource_server.rst`.
* #1904 Dynamic client registration stores the `client_uri`, `logo_uri`, `policy_uri` and `tos_uri`
  client metadata (RFC 7591 §2, OpenID Connect Dynamic Client Registration 1.0 §2), which were
  previously dropped, reports them in registration and RFC 7592 management responses, and the
  consent page (`oauth2_provider/authorize.html`) shows the logo and links to the other three
  through a new `oauth2_provider/client_branding.html` partial. Each must be an absolute `https`
  URL, enforced at registration (`invalid_client_metadata`) and by `Application.clean()`. Under a
  Content Security Policy, `img-src` has to allow a client's logo host for the logo to load.
  Migration `0028_application_client_display_metadata` adds the four Application fields; it skips a
  swapped Application model, so run `makemigrations` for your app (no data step is needed). The
  demo IdP's login page (`tests/app/idp`) shows them too, for the OpenID certification
  `oidcc-registration-logo-uri`, `-policy-uri` and `-tos-uri` review modules.
### Changed
* #1928 `REQUEST_APPROVAL_PROMPT = "force"` (the default) and `approval_prompt=force` no longer
  apply to a request with `prompt=none`, which must not show the consent page (OpenID Connect Core
  1.0 §3.1.2.1). Such a request is now answered from remembered consent, an unexpired access token
  for the user and client that covers the requested scopes, claims and RFC 8707 resources, and
  otherwise with `consent_required`. Before, it showed the consent page. A deployment that relied on
  `force` to never issue tokens without a page should know that a client holding such a token can
  now renew silently.
* #1896 `Application.clean()` now validates each entry in `post_logout_redirect_uris` with the
  `REDIRECT_URI_VALIDATOR` (by default against `ALLOWED_REDIRECT_URI_SCHEMES`), reporting problems on
  that field, as it already did for `redirect_uris`. While RP-Initiated Logout is enabled with
  `OIDC_RP_INITIATED_LOGOUT_STRICT_REDIRECT_URIS` on, it also refuses an `http` entry for an
  application that is not confidential, since RP-Initiated Logout would never redirect to it. This
  applies to the admin, the application management views, `manage.py createapplication` and Dynamic
  Client Registration alike, so an application whose stored post-logout redirect URIs break either
  rule is now refused there until they are corrected.
* #1898 `OIDC_SERVER_CLASS` defaults to `oauth2_provider.authorization_server.oidc.server.Server`, an
  `oauthlib.openid.Server` subclass whose UserInfo endpoint can sign its response. A custom server
  class should derive from it; with one derived from `oauthlib.openid.Server`, UserInfo stays JSON
  and signing is neither advertised nor accepted at registration.
* #1898 Dynamic Client Registration and Client ID Metadata Documents no longer ignore
  `userinfo_signed_response_alg` while OpenID Connect is enabled: `RS256` is honoured when the
  server can sign UserInfo, and any other value (or `RS256` when it cannot) is refused with `invalid_client_metadata`, or makes a CIMD
  document invalid, so a re-fetched document naming one keeps its last good registration.
* #1898 A JWT signed with the OpenID Provider key but without a `jti`, such as a signed UserInfo
  response, is not accepted where an ID Token is expected: as an RP-Initiated Logout
  `id_token_hint` it is rejected, and as a bearer token it is refused.
* #483 A non-positive or non-numeric `ACCESS_TOKEN_EXPIRE_SECONDS` is now rejected with
  `ImproperlyConfigured` (and reported by `manage.py check` as `oauth2_provider.E006`) instead of
  being applied inconsistently: `0` previously meant "expire immediately" for the stored token while
  oauthlib reported `3600` to the client, and a negative value issued an already-expired token.
* #1287 RP-Initiated Logout no longer rejects an `id_token_hint` whose ID Token is no longer stored.
  Such a request previously returned HTTP 400; it now takes the prompt-or-logout path, so deployments
  relying on the 400 will see 200 (prompt) or 302 (redirect) instead. "No longer stored" covers an ID
  Token deliberately revoked (`IDToken.revoke()` deletes the row) and one that never existed, not only
  one another RP's logout deleted. Verification itself is unchanged: a hint that cannot be verified is
  still rejected, and a `client_id` supplied alongside it is still required to match the RP the ID
  Token was issued for.
* #1287 Orphaned-`id_token_hint` requests that are still rejected now report the error they actually
  hit rather than a blanket invalid-ID-Token error, because the checks past that point are now
  reached. A mismatched `client_id` reports "Mismatch between the Client ID of the ID Token and the
  Client ID that was provided" and a `post_logout_redirect_uri` that is not the requesting RP's
  reports "Invalid post logout redirect URI", both still `invalid_request` with HTTP 400; declining
  the logout confirmation form now reports `logout_denied` rather than `invalid_request`. Deployments
  that branch on the `error` code or match on the description -- in a custom `error_response()`, an
  overridden `logout_confirm.html`, or log-based alerting -- should check those paths.
* #1287 `RPInitiatedLogoutView.validate_logout_request_user()` now returns an `(id_token, claims)`
  tuple rather than the `IDToken` alone, and `RPInitiatedLogoutView.get_request_application()` takes a
  third `claims` argument. Subclasses overriding either method must be updated.
* Reorganized the package by OAuth2 role. Shared plumbing now lives under `oauth2_provider.core`,
  authorization-server / OpenID Connect Provider code under `oauth2_provider.authorization_server`
  (with an `authorization_server.oidc` facet), and resource-server code under
  `oauth2_provider.resource_server`. The role packages re-export their public API for imports by role
  (e.g. `from oauth2_provider.resource_server import ProtectedResourceView`). The resource-server slice
  of `OAuth2Validator` (bearer-token validation, the RFC 7662 introspection client, and the RFC 8707
  resource-indicator helpers) moved to `oauth2_provider.resource_server.validators` as a
  `ResourceServerValidatorMixin` that `OAuth2Validator` composes; the public validator class, its
  import path, and its behavior are unchanged. The view layer, its mixins, and the URL patterns were
  likewise moved/split by role (with `oauth2_provider/urls.py` kept as a back-compat aggregator that
  preserves `app_name`, `urlpatterns`, and the public `*_urlpatterns` names), and `OAuthLibMixin` was
  decomposed into a shared `OAuthLibCoreMixin` plus role-specific view mixins. All moves ship with
  backward-compatible import shims (see Deprecated); the swappable-model, generator, and settings
  modules were intentionally left in place. A new `oauth2_provider.client` package holds the
  *client*-side helpers — currently the RFC 7523 assertion builder `make_client_assertion()` — kept
  standalone (no `authorization_server` imports, no app-registry or model access) so a plain client
  application can use it; the resource server imports from it when authenticating to a *remote*
  authorization server's introspection endpoint, where it is itself acting as a client. The RFC 7523
  verification half lives in `oauth2_provider.authorization_server.client_assertions` and the
  SSRF-hardened fetcher in `oauth2_provider.core.safe_fetch`. The RFC 9126 PAR modules moved the same
  way, to `oauth2_provider.authorization_server.{par,views.par}`. Because all of these modules are new
  in this unreleased cycle, they move without shims or deprecations. The package layout and its
  conventions are documented in `docs/package_layout.rst` (and summarized for agents in `AGENTS.md`).
* #1874 An RFC 7592 `PUT` echoing an `id_token_signed_response_alg: HS256` that an administrator set is
  now refused with `invalid_client_metadata` when the stored client secret is shorter than 32 octets,
  since OpenID Connect Core 1.0 section 16.19 requires an HS256 client secret to hold at least that
  many. The application is left unchanged. The default `CLIENT_SECRET_GENERATOR_LENGTH` of 128
  satisfies it. An echoed value the client no longer qualifies for is still refused, but the
  `error_description` now reads `id_token_signed_response_alg '<value>' is not available for this
  client:` followed by the specific reason, instead of the previous single message naming
  `client_secret_jwt` and the implicit grant.
* #1874 The Dynamic Client Registration documentation now states that `id_token_signed_response_alg`
  accepts only `RS256` at registration, and why `HS256` is not offered to dynamically registered
  clients: `HS256` would make the client secret the ID Token signing key, and `RS256` is the
  algorithm OpenID Connect Core 1.0 section 15.1 requires of an OpenID Provider that signs its ID
  Tokens and OpenID Connect Discovery requires in `id_token_signing_alg_values_supported`. A newly
  requested `HS256` is still refused, now with a message saying so. #1871, which proposed offering
  it, is closed as not planned.
* #1845 A Client ID Metadata Document carrying both `jwks` and a non-empty `jwks_uri` is now refused
  whatever its `token_endpoint_auth_method`, as RFC 7591 section 2 requires. Such a document was
  previously accepted when it chose `none`, with both fields ignored. A client first seen with one is
  now refused, and an existing client whose document carries both keeps its last good registration
  but no longer picks up document changes until one of the two fields is removed. See
  `docs/cimd.rst`.
* The unreleased RFC 9126 PAR store is renamed for what it holds: a validated authorization request
  behind a single-use `request_uri`, which the authorization endpoint also uses to carry a request
  across a login. `PushedAuthorizationRequest` / `AbstractPushedAuthorizationRequest` are now
  `StoredAuthorizationRequest` / `AbstractStoredAuthorizationRequest`, the
  `OAUTH2_PROVIDER_PAR_REQUEST_MODEL` setting is now
  `OAUTH2_PROVIDER_STORED_AUTHORIZATION_REQUEST_MODEL`, `get_par_request_model()` is now
  `get_stored_authorization_request_model()`, and `create_pushed_authorization_request()` is now
  `create_stored_authorization_request()`. The store functions moved from
  `oauth2_provider.authorization_server.par` to the new
  `oauth2_provider.authorization_server.stored_requests` as `store_authorization_request()` (which
  now takes `expires_in`), `consume_authorization_request()`, `StoredAuthorizationRequestError` and
  `REQUEST_URI_PREFIX`. As these names were never released, there are no shims. Migration `0029`
  renames the table in place, so outstanding `request_uri` values stay usable. A project tracking
  master that swapped the model must rename the setting first: `manage.py check` and `migrate` report
  the old one as `oauth2_provider.E008`. A fresh install that swaps the model still gets an empty,
  unused default table from migration `0025`, and admin permissions granted on the old model's
  codenames must be granted again. PAR behavior is unchanged.

### Deprecated
* `oauth2_provider.core.backends_oauthlib._add_iss_to_redirect` was promoted to the public
  `oauth2_provider.core.utils.add_iss_to_redirect`, so the view layer and external code can
  build RFC 9207-compliant redirects without importing a private name. The old private name
  (and its `oauth2_provider.oauth2_backends` shim re-export) still resolves to the same
  function but emits a `DeprecationWarning` and will be removed in django-oauth-toolkit 4.0.
* #657 The `False` default of the new `REQUIRE_FORM_ENCODED_REQUEST_BODY` setting, which is scheduled
  to become `True` in 4.0. Until then a POST body that is not `application/x-www-form-urlencoded` still
  reaches the token, revocation, introspection, device-authorization and PAR endpoints, but each one
  emits a `DeprecationWarning` and an `oauth2_provider` logger warning naming the coming HTTP 415.
  Compliant requests emit nothing, so a deployment whose clients already send form-encoded bodies stays
  quiet and the default flip will be a no-op for it. Note that Django's test client sends
  `multipart/form-data` for `client.post(url, data={...})`, so a test suite that posts to these
  endpoints that way is a likely source of the warnings and will need a `content_type` before 4.0.
* Several modules moved into role-based subpackages (see Changed below). The old top-level import paths
  still work but now emit a `DeprecationWarning` and will be removed in 4.0. Update imports as follows:
  `oauth2_provider.{compat,exceptions,http,scopes,signals,utils,checks,bcp}` →
  `oauth2_provider.core.*`; `oauth2_provider.oauth2_backends` →
  `oauth2_provider.core.backends_oauthlib`; `oauth2_provider.{dcr,cimd,forms,admin}` →
  `oauth2_provider.authorization_server.*`;
  `oauth2_provider.{www_authenticate,backends,decorators,middleware}` →
  `oauth2_provider.resource_server.*`. `oauth2_provider.admin` keeps working silently (no warning) so
  Django admin autodiscovery is unaffected. `oauth2_provider.oauth2_validators.OAuth2Validator` and the
  RFC 8707 helper functions keep their import paths.
* The view layer moved into role packages too: `oauth2_provider.views.{base,introspect,device,
  dynamic_client_registration,application,token}` → `oauth2_provider.authorization_server.views.*`;
  `oauth2_provider.views.oidc` → `oauth2_provider.authorization_server.oidc.views`;
  `oauth2_provider.views.generic` → `oauth2_provider.resource_server.views.generic`. The view mixins
  split by role (`oauth2_provider.views.mixins` → `oauth2_provider.core.views.OAuthLibCoreMixin`,
  `oauth2_provider.authorization_server.views.mixins.AuthorizationServerViewMixin`,
  `oauth2_provider.resource_server.mixins`, `oauth2_provider.authorization_server.oidc.mixins`), and
  `oauth2_provider.views.metadata` split into the authorization-server (RFC 8414) and resource-server
  (RFC 9728) metadata modules. `from oauth2_provider.views import <View>` and the combined
  `oauth2_provider.views.mixins.OAuthLibMixin` still work; the combined mixin emits a
  `DeprecationWarning` when subclassed. Note that it is now a *recombination* of the two role mixins
  rather than their ancestor, so it no longer appears in any shipped view's MRO: `issubclass(TokenView,
  OAuthLibMixin)` is now `False`, and setting or patching an attribute on the combined mixin no longer
  reaches the views — silently, without raising. Each view also exposes only its own role's methods
  now (authorization-server views lose `verify_request`/`authenticate_client`/`unauthenticated_response`;
  resource-server views lose `error_response` and the `create_*_response` builders). Likewise, module
  globals used as patch targets moved with their code — patch
  `oauth2_provider.resource_server.validators` rather than `oauth2_provider.oauth2_validators` for
  `requests`, `datetime` and `AccessToken`. See `docs/upgrade.rst` for the full list; runtime behavior
  is unchanged in every case, only subclassing and patching are affected.

### Removed
* #1944 Remove support for Django 4.2, 5.0 and 5.1 and for Python 3.10, which have reached end of
  life. Django 5.2 and Python 3.11 are now the minimum supported versions.

### Fixed
* #1974 Three more malformed tokens no longer end the request with an error. A JSON serialization
  whose protected header sets `"b64": false` is read now: its payload is parsed when it is an
  unencoded string of claims, and refused when it is any other JSON type. An `aud` claim naming
  more than 100 audiences, and a correctly signed token whose `jti` is not a UUID, are refused
  where the lookup they reach would be made. A JSON serialization cannot reach a protected
  resource over HTTP, because oauthlib only routes a bearer token to `validate_jwt_bearer_token`
  when it starts with `ey` and has two or four dots, so it is answered on RP-Initiated Logout
  (`id_token_hint`) and where such a token is handed to the validator directly; the other two are
  answered on both. As with the tokens #1949 rejects, the answer is an invalid token.
* #1965 A device grant (RFC 8628) is consumed when the device redeems its `device_code`. Issuing the
  token moves the grant to the new `used` status (migration `0033`; a swapped `DeviceGrant` model
  needs a migration of its own app for the new choice), and a further poll with the same code is
  answered with `invalid_grant` (RFC 6749 section 5.2), as a reused authorization code is, on every
  oauthlib version. Before, an authorized grant was never consumed, so a device could poll the token
  endpoint with the same `device_code` and receive a new access token and refresh token on every
  poll until the grant expired. The grant is consumed where the token is saved
  (`OAuth2Validator.save_bearer_token`), so a request that fails validation does not spend the code,
  and two polls racing for one code get exactly one token. The device grant status page reports
  "Device Used" once the token has been issued. `AbstractDeviceGrant.is_expired()` leaves a used
  grant used, so a spent code never reads as merely expired, and `DeviceConfirmView` writes the
  user's decision with a conditional update on a pending grant, so a stale form post can neither
  reverse a decision nor reopen a used grant. The system check that keeps the token models in one
  database now covers the device grant model too, since the grant is consumed in the token's
  transaction.
* #1950 The device authorization grant (RFC 8628) works with oauthlib 4.0.1, which broke it in two
  places. The device authorization endpoint answered every request with HTTP 500, because oauthlib
  now adds the scopes it resolved to its response as a `scope` key, which RFC 8628 section 3.2 does
  not define and the view passed on to `DeviceCodeResponse`; the grant now stores that scope and the
  device gets the same response as before. The token endpoint then failed the poll with HTTP 500,
  because oauthlib now asks the validator for the device code's status through the new
  `validate_device_code(client_id, code, request)` hook, which `OAuth2Validator` did not implement.
  It now looks the grant up by `device_code` and the authenticated `client_id`, reports
  `authorization_pending`, `access_denied` or `expired_token` (marking the grant expired) as
  `TokenView` did, and for an authorized grant sets the approving user and the stored scopes on the
  request. The grant's scopes are what the user approved, so they also replace a `scope`
  parameter sent with the poll (RFC 8628 section 3.4 defines none), and a grant approved without
  scopes yields a token without scopes: oauthlib takes an empty scope set for an absent one and
  falls back to the poll's `scope` and then the client's default scopes, so
  `OAuth2Validator.get_default_scopes()` answers with the grant's own scopes while a device code
  grant is redeemed (`request.device_grant`), on every oauthlib. What the device sees depends on
  the installed oauthlib:
  * oauthlib 4.0.1 and later: the grant stores the scope oauthlib resolved (none when oauthlib
    resolved none) instead of asking the scopes backend again. `TokenView` leaves the poll to
    oauthlib and the hook, so an unknown
    `device_code`, or one issued to another client, is answered with `invalid_grant` (HTTP 400,
    RFC 6749 section 5.2) instead of HTTP 404 `device_not_found`, and a device cannot learn the
    state of another client's grant. The device authorization endpoint validates `scope`, so a
    scope the application may not use (or a whitespace-only one) is answered with `invalid_scope`,
    as the authorization endpoint already did, instead of being stored on the grant. The default
    `OAUTH_PRE_TOKEN_VALIDATION` validator no longer raises on an unknown `device_code`.
  * oauthlib 4.0.0 and earlier: unchanged. oauthlib neither sends the key nor calls the hook, and
    `TokenView` keeps checking the grant itself.
* #1953 The consent page names the host the user will be sent to (the full URI for a custom-scheme
  redirect such as `myapp://callback`), and, for a client registered through a Client ID Metadata
  Document, the host that declared the client name. Both were only in hidden form fields.
* #1949 A malformed bearer JWT no longer fails with HTTP 500. `OAuth2Validator._get_key_for_token`
  parsed the unverified token outside any `try`, so a token that is not a JWS, whose payload is not
  UTF-8, not a JSON object or nested too deeply to parse, or whose `aud` is not a string or a list
  of strings raised from `validate_jwt_bearer_token` and from RP-Initiated Logout instead of being
  rejected. It now fails closed and returns `None`, like `client_assertions._peek_assertion`, so the
  token is rejected like any other invalid token: a protected resource denies the request and
  RP-Initiated Logout answers HTTP 400. The same holds for a token whose `aud` holds a NUL or a lone
  surrogate, for one whose `aud` is the `client_id` of an application that signs no ID Tokens (no
  algorithm, or HS256 with an empty or hashed secret: `jwk_key` raised `ImproperlyConfigured`), and
  for an `id_token_hint` in a JSON serialization of JWS, which `jwcrypto.jwt.JWT` refuses with
  `ValueError`. A token whose `aud` is an RS256 application is rejected as well when
  `OIDC_RSA_PRIVATE_KEY` is unset or is not a usable key (not a PEM private key, encrypted, or of
  a type jwcrypto does not handle), and that misconfiguration is logged as an error on the
  `oauth2_provider` logger. Both callers also reject the token when a subclass overrides
  `_get_key_for_token` with a body that raises, such as the one it had before this change.
* #1891 An OpenID Connect authorization request with `prompt=none` no longer fails with HTTP 500
  on the stock `OAuth2Validator`. It did not implement oauthlib's `validate_silent_login` and
  `validate_silent_authorization` hooks, so oauthlib's `NotImplementedError` escaped from the
  authorization endpoint, for logged-in and anonymous users alike, and from the pushed
  authorization request endpoint. Both hooks now return `True` and leave the login and consent
  decisions to `AuthorizationView`, which handles such a request as it does one without the
  `openid` scope (`login_required` for an anonymous user, and the #1928 consent handling for a
  logged-in one). oauthlib asks the hooks twice: while the request is validated, with no user on
  its request, and when the response is created, with `request.user` set. An override that
  decides per user should decide on the second call. Validators that override the hooks are
  unaffected.
* #1957 A malformed JWT client assertion (RFC 7523) no longer fails with HTTP 500 at the token
  endpoint. From an assertion nobody had signed, a payload nested too deeply for the JSON parser
  raised `RecursionError`, and, on jwcrypto before 1.6.2, a `crit` header that is not a list
  raised `TypeError`. From one signed with the client's key, a claim nested just shallow enough to
  pass the first parse raised `RecursionError` when jwcrypto parsed the claims again (seen on
  Python 3.11), and, on jwcrypto before 1.6.2, an `exp`, `iat` or `nbf` claim raised `TypeError`
  when it was a list or an object and `OverflowError` when it was `Infinity`, `-Infinity` or
  `1e999`. All of them now fail client authentication with `invalid_client`, as
  `authenticate_client_assertion` documents. jwcrypto 1.6.2 and later reject the `crit` and time
  claim cases themselves.
* #1947 A user who is not logged in and follows the `request_uri` of a pushed authorization
  request with `prompt=none` gets `login_required` at the client's redirect URI (OpenID Connect
  Core 1.0 §3.1.2.1) instead of the login page, with or without the `openid` scope. The
  authorization endpoint read `prompt` from the query only, and a pushed request keeps it in the
  store. For such a user it now consumes the stored request at once, as it already resolves a
  request object, and stores any other request again under a new `request_uri` that the login
  page returns to. Logging in therefore has to finish within `PAR_REQUEST_URI_LIFETIME_SECONDS`,
  for a request object too (`OIDC_REQUEST_OBJECT_STORE_LIFETIME_SECONDS` still covers
  registering), and an unknown, used or expired `request_uri` gets its `invalid_request` page
  before the login rather than after it.
* #1958 Dynamic Client Registration (RFC 7591) and client configuration (RFC 7592) no longer fail
  with HTTP 500 when `client_name` is a JSON `null`. `Application.name` is not nullable and
  `full_clean()` does not refuse `None` for it, so `save()` raised `IntegrityError`. A `null` now
  counts as an omitted name, as it already does for `client_uri`, `logo_uri`, `policy_uri` and
  `tos_uri`. A `client_name` of any other JSON type is refused with `invalid_client_metadata`; it
  used to be stored as its Python representation (`["Acme"]` became the name `['Acme']`), which is
  what the End-User would then see. Client ID Metadata Documents already refused it.
* #1928 An authenticated authorization request with `prompt=none` that still
  needs consent redirects with `error=consent_required` instead of rendering
  the consent page. OpenID Connect Core 1.0 §3.1.2.1 forbids any consent UI
  when `prompt` is `none`, and §3.1.2.6 defines `consent_required` for that
  case. Clients with `skip_authorization`, and clients the user has already
  granted an unexpired access token for the requested scopes and claims (and,
  under `force`, RFC 8707 resources), get their response without a page: under
  `prompt=none` that grant is the client's pre-configured consent whatever
  `approval_prompt` or `REQUEST_APPROVAL_PROMPT` says. An implicit
  `response_type=id_token` client
  has no access token, so it gets `consent_required` unless it has
  `skip_authorization`.
* #1959 A `resource` parameter (RFC 8707) whose authority `urllib.parse.urlsplit()` refuses, such
  as the unbalanced IPv6 literal in `https://[::1/v1`, no longer fails with HTTP 500 at the token
  and authorization endpoints. `_parse_and_validate_uri` only caught the `ValueError` of a
  malformed port, not the one `urlsplit()` raises itself. Such a value is now an invalid resource
  indicator (`invalid_target`), and `validate_resource_as_url_prefix` treats it as a mismatch.
* #1938 `TokenView.device_flow_token_response` now checks `device.is_expired()` when polling `/o/token/`,
  so polling after a device grant's deadline returns `expired_token` (RFC 8628 §3.5) instead of
  `authorization_pending`, and an authorized grant can no longer be exchanged for tokens after its
  deadline.
* The Dynamic Client Registration endpoints (RFC 7591 `POST` and RFC 7592 `PUT`) and the CIMD
  metadata fetcher now answer a JSON document nested deeply enough to exhaust the interpreter's
  recursion limit with HTTP 400 `invalid_client_metadata` (respectively a `CIMDError`) instead of
  letting the `RecursionError` escape as HTTP 500.
* A CIMD client ID metadata document whose JSON escapes decode to a lone UTF-16 surrogate (for
  example `"client_name": "Acme\ud800"`) is now refused as an invalid document: resolution logs
  it at INFO and arms the failure backoff like any other bad document. Before, the value passed
  the metadata checks and failed inside `Application.save()`, which was logged as an unexpected
  error with a full stack trace. The check mirrors the one Dynamic Client Registration (#1930) and
  request objects already make.
* #1919 Dynamic Client Registration rejects a lone Unicode surrogate while parsing the
  metadata, on POST and on RFC 7592 PUT, with HTTP 400 `invalid_client_metadata`. A rejected
  PUT leaves the stored URIs in place. `client_name` and `client_uri` used to pass their own
  checks and then raise `UnicodeEncodeError` while the database encoded the row.
  `AllowedURIValidator` still rejects a lone surrogate in a redirect URI for the admin and
  allowed origins. A paired surrogate escape stays allowed.
* #1918 `AllowedURIValidator` rejects a non-numeric or out-of-range port such as
  `https://rp.example.com:abc/bye` or `:99999`. This applies to every field it validates, including
  `allowed_origins`, and to custom validators that subclass it. Redirect URI matching treats a
  malformed port in a stored or requested URI as a mismatch instead of raising `ValueError`, so one
  bad legacy entry no longer breaks the valid URIs registered beside it. RP-Initiated Logout and the
  authorization endpoint both returned HTTP 500 for an affected client. An application already stored
  with a malformed port now fails `clean()` on its next save, for example in the admin, so operators
  must correct those values.
* #1899 An unexpected error while fetching or reading a `private_key_jwt` client's `jwks_uri`
  (RFC 7523), such as a deeply nested JSON document that exhausts the parser's recursion limit, now
  fails client authentication with `invalid_client` and arms the fetch failure backoff, instead of
  returning a 500 on every attempt. `safe_fetch.fetch_https_json` reports such a document as invalid
  JSON.
* #1915 The authorization and pushed authorization request endpoints accept the values of a
  multi-valued `response_type` in any order, as RFC 6749 §3.1.1 requires: `id_token code` is served
  exactly like `code id_token`, and `token id_token` like `id_token token`. Any ordering but the one
  oauthlib registers used to be refused, with `unauthorized_client` when it contained `code` and
  `unsupported_response_type` otherwise. `OAuthLibCore` now hands oauthlib the registered
  ordering. A value that names a response type twice is still refused.
* #1897 A `private_key_jwt` client assertion whose `kid` several keys in the client's JWK Set
  share no longer fails with a server error: jwcrypto refuses to pick between them, so each is
  tried, and the assertion verifies if any of them signed it.
* #1013 `prompt=login` now works with pushed authorization requests (RFC 9126). The pushed
  `request_uri` is used up when the authorization request is read, yet the login page's return URL
  carried the expanded parameters instead, which a client required to use PAR could not complete.
  The parameters are now stored again for the same client, and the return URL carries only the new
  `request_uri`, which expires after `PAR_REQUEST_URI_LIFETIME_SECONDS`. Repeated `resource`
  parameters are no longer reduced to the last one in the `prompt=login` return URL.
* #1013 `prompt=login` can no longer be skipped by following the login page's return URL without
  logging in. The prompt used to be dropped from that URL; it is now kept, and the login the
  authorization endpoint asked for is verified by checking that the current session has been
  authenticated by a new login since. Coming back without one gets `login_required` for the client,
  and an anonymous user with a pushed `prompt=login` request logs in once rather than twice.
* #1894 The authorization endpoint accepts the authorization request by HTTP POST, with the
  parameters form-serialized in the body, as OpenID Connect Core 1.0 §3.1.2.1 requires; it was
  refused as a consent submission without a CSRF token. It answers with a redirect (303) to the
  same request sent by GET. `AuthorizationView` is now CSRF-exempt and enforces CSRF on consent
  submissions only: a POST carrying the consent form's `allow` field or a CSRF token (field or
  header), and any other unsafe method. It does so itself, so consent is now CSRF-protected even
  without `CsrfViewMiddleware`. `AuthorizationView.is_consent_submission` tells the two kinds of
  POST apart.
* #1900 The OpenID Connect discovery document now publishes `grant_types_supported`, built from
  `OAUTH2_GRANT_TYPES_SUPPORTED` with the same `COMPLIANT_BCP_RFC9700_*` filtering as the RFC 8414
  metadata. Omitting it made relying parties assume the default `["authorization_code", "implicit"]`
  and hide `refresh_token`. With `COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT` on, `implicit` now stays in
  `grant_types_supported` of both documents while a hybrid response type (for example `code token`)
  is still advertised, because hybrid response types need it. Previously the RFC 8414 metadata
  dropped it in that case.
* #1895 Dynamic Client Registration (RFC 7591) now registers OpenID Connect hybrid clients. A
  `grant_types` list holding both `authorization_code` and `implicit` (with or without
  `refresh_token`) creates an application with the OpenID Connect hybrid grant, and registration
  and RFC 7592 management responses report it as `["authorization_code", "implicit",
  "refresh_token"]`. Before, such a registration was refused with `invalid_client_metadata`. A
  `response_types` list, previously ignored, is now checked against the grant types (RFC 7591
  section 2.1, OpenID Connect Dynamic Client Registration 1.0 section 2). A response type the
  registered grant cannot serve is refused with `invalid_client_metadata`, for example `code
  id_token` without `implicit`, plain `code` for a hybrid client, or one the server does not
  advertise (any `id_token` response type without OpenID Connect, and the implicit ones while
  `COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT` is enabled); the hybrid pair itself is refused when the
  server serves no hybrid response type. Registration and management responses now include
  `response_types`: the response types the registered grant serves on this server, which the
  server provisions whether or not the request sent the field (an empty list for grants without
  an authorization endpoint flow).
* #1880 The Dynamic Client Registration (RFC 7591) response now includes `client_secret_expires_at`
  (`0`, since the toolkit's client secrets do not expire) whenever it returns a `client_secret`, as
  RFC 7591 section 3.2.1 requires, and reports `client_id_issued_at` in registration and RFC 7592
  management responses.
* #1883 The authorization endpoint now rejects request objects (OpenID Connect Core 1.0 section 6),
  which the toolkit does not support, instead of ignoring them. A `request` parameter is answered
  with `request_not_supported`, and a `request_uri` that is not a PAR request URI with
  `request_uri_not_supported`. The error is redirected to the client once its redirect URI has been
  validated, before the user is asked to log in, so `prompt=none` gets it too. Before, `request` was
  silently ignored, losing the `state` and `nonce` it carried, and every `request_uri` was treated
  as a PAR reference and failed with an error page. Both discovery documents now publish
  `request_parameter_supported` and `request_uri_parameter_supported` as `false`; OpenID Connect
  Discovery defaults the latter to `true`. PAR `request_uri` handling is unchanged.
* #1881 Authorization errors for response types that include `token` or `id_token` (the implicit
  and hybrid flows) are now returned in the redirect URI fragment, the same encoding as their
  successful responses, as OAuth 2.0 Multiple Response Type Encoding Practices §5 and OpenID
  Connect Core §3.2.2.6 and §3.3.2.6 require. They were always put in the query: oauthlib
  validation errors (e.g. a missing `nonce`), the resource owner denying access, an invalid
  `resource`, and the `prompt=none` `login_required` redirect. Responses for `code` and `none`
  stay in the query unless `response_mode=fragment` is requested. The RFC 9207 `iss` parameter
  follows the error into the fragment. A `response_mode` the server cannot honour is now
  refused with an HTTP 400 and no redirect, as OpenID Connect Core §3.1.2.6 requires: an
  unsupported mode such as `form_post` or an unknown value, which was previously ignored, and
  `response_mode=query` with one of those response types, which was previously honoured although
  the query encoding must not be used for them. This applies to every response type, on the
  authorization request, the consent POST and pushed authorization requests, and to error
  responses (e.g. a denied consent or a missing `response_type`) as well. The consent form
  now carries `response_mode` in a hidden field, so a mode sent through a pushed authorization
  request (RFC 9126) is kept after consent; it was lost because the form posts back to a URL
  that carries only `request_uri`. A custom `authorize.html` that renders the form's hidden fields
  one by one should add `response_mode`; without it the mode is still read from the URL the form
  posts back to, which carries it for every request except a pushed one.
* #1853 Applications registered from a Client ID Metadata Document or through Dynamic Client
  Registration (RFC 7591) now get an ID Token signing algorithm. Neither path set
  `Application.algorithm`, so an `openid` request from such a client failed at the token endpoint
  with "This application does not support signed tokens". Both now apply the OpenID Connect Dynamic
  Client Registration 1.0 default for `id_token_signed_response_alg`: `RS256` whenever
  `OIDC_ENABLED` and `OIDC_RSA_PRIVATE_KEY` are configured (the only algorithm a public or
  hashed-secret client can use), and no algorithm otherwise. An explicit
  `id_token_signed_response_alg` is honoured when it is `RS256` and refused otherwise
  (`invalid_client_metadata` for DCR, an invalid document for CIMD; `HS256` is not offered,
  see #1871). DCR responses report the registered `id_token_signed_response_alg`, and both a
  CIMD re-fetch and a DCR `PUT` re-derive it, so a client registered before the key existed gains
  `RS256` on its next refresh or update (a `PUT` echoing the reported `RS256` keeps it while the
  server can still sign with it). Note that a CIMD document naming any other algorithm was previously
  accepted with the parameter ignored and is now refused: an existing client keeps its last good
  registration but no longer picks up document changes until the parameter is removed.
* The OpenID Connect discovery document (`/.well-known/openid-configuration`) now advertises
  `registration_endpoint` when `DCR_ENABLED` is on, as the RFC 8414 metadata document already did.
  Relying parties and the OpenID conformance suite locate the RFC 7591 endpoint through OpenID
  Connect Discovery, where it is a RECOMMENDED field.
* #1846 The `iss` authorization-response parameter (RFC 9207, gated by
  `COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS`) is now added to error redirects as well as
  successful ones. RFC 9207 §2 requires it on every authorization response, but it was only
  ever added on the success path in `create_authorization_response`; an error redirect (e.g.
  the resource owner denying access) built its `Location` header directly in
  `AuthorizationServerViewMixin.error_response` with no `iss` injection at all. The
  `prompt=none` `login_required` error redirect (OIDC Core §3.1.2.6), built separately in
  `AuthorizationView.handle_no_permission`, now carries `iss` as well (#1863). Note that
  OIDC Core §3.1.2.6 says error responses "SHOULD NOT" carry parameters beyond `error` and
  `state`; RFC 9207's later, specific MUST — advertised through
  `authorization_response_iss_parameter_supported` and opted into via this setting — is why
  `iss` is added regardless.
* The Django Ninja `HttpOAuth2` authenticator no longer sets `request.user` to `None` for an
  access token with no user (such as one issued through the `client_credentials` grant), which
  made any endpoint reading `request.user.is_authenticated` fail with a 500. `request.user` is now
  an `AnonymousUser` for such tokens; the client remains identifiable through `request.auth`.
* #1843 Refresh-token rotation no longer fails on Oracle, or any backend where `select_for_update()`
  cannot be combined with `LIMIT`, with `NotSupportedError: LIMIT/OFFSET is not supported with
  select_for_update on this database backend`. The previous access token is now looked up with
  `.get()` instead of `.filter(...).first()`; `source_refresh_token` is a `OneToOneField`, so the
  lookup matches at most one row either way.
* #1860 Importing from the deprecated `oauth2_provider.admin` path inside a project admin module
  that is itself named in `APPLICATION_ADMIN_CLASS` (or another `*_ADMIN_CLASS` setting) no longer
  fails at startup with `ImportError: cannot import name ... from partially initialized module
  'oauth2_provider.admin'`. The canonical admin module resolves those settings while it is being
  imported, and the shim was not yet aliased to it at that point; it now forwards attribute
  lookups to the canonical module during initialization. The old path keeps working as the
  deprecation policy promises, still without a warning.
* #1861 The OIDC UserInfo endpoint now accepts access tokens bound to this server with an
  RFC 8707 `resource` indicator. `create_userinfo_response` passed the relative request path to
  oauthlib, so the audience check could never match an absolute resource URI and every
  resource-bound token got a 401 at UserInfo while the same token was accepted by protected views.
  The URI is now made absolute, as `verify_request` already does.
* #1857 CIMD now reads `token_endpoint_auth_methods_supported` when the `token_endpoint_auth_method`
  a document chooses is one this server does not register, and registers the client with the first
  offered method it does support. A client that chooses `private_key_jwt` but says, in the same
  document, that it can also be a public client was rejected outright; ChatGPT's published document
  has exactly that shape. A method this server supports is still honoured as chosen and never
  downgraded, and a document that declares a shared-secret method is still rejected however the plural
  field offers to negotiate. Both fields are type-checked, and a declared method must appear in the
  plural list when both are present. Because the plural field was previously ignored, a document that
  declares `none` (or declares nothing) but publishes a list without `none`, an empty list, or a
  malformed one resolved before and is now refused; a client already registered from such a document
  keeps its stored registration, as for any refetch that fails, until the document is fixed. A
  refusal whose methods are registrable but not advertised by this server is a policy refusal with
  the policy backoff described under #1845, not a failed fetch. See `docs/cimd.rst`.
* #1855 CIMD metadata that declares a supported grant type alongside one this library does not implement is now
  accepted instead of rejected as a whole. Unsupported entries are dropped as server policy, following the
  precedent of RFC 7591 sections 2 and 3.2.1, and logged at `INFO`. A document is refused only when none of its
  `grant_types` is one this library registers, and `authorization_code` is chosen when more than one is
  supported. See `docs/cimd.rst`.
* The Django Ninja `HttpOAuth2` authenticator no longer sets `request.user` when a subclass's
  `authenticate` rejects the access token. Previously, a later authenticator in the same list which
  relies on `request.user` (such as Ninja's `django_auth`) would then accept the rejected request.
  Within `authenticate`, use `access_token.user`, as `request.user` is only set upon success.
* #1828 Two resource-server paths no longer log at the wrong level. A non-200 introspection
  response is an ordinary response, not an exception, so it is logged with `log.warning` instead
  of `log.exception` — the latter appended a meaningless `NoneType: None` line to every such
  record, and attached an unrelated traceback whenever the call happened to be made from inside
  some outer `except`. And `OAuth2ExtraTokenMiddleware` logged a full traceback for every request
  carrying a bearer token that does not resolve, which is the normal outcome for an expired,
  revoked or bogus token; it is now a single `log.debug` line. Operators filtering these records
  at `ERROR` level will stop seeing them.
* #1827 The remote introspection POST is now time-bounded by a new
  `RESOURCE_SERVER_INTROSPECTION_TIMEOUT_SECONDS` setting (default `5`, matching the other outbound
  fetch timeouts). `requests` applies no timeout of its own, so an authorization server that accepted
  the connection and then stalled held one worker per request carrying a bearer token until the pool
  was exhausted. A timeout is handled like any other failed introspection request: the token is
  treated as invalid.
* #1287 RP-Initiated Logout is now idempotent, as the specification requires. Once one RP logged an
  End-User out, `do_logout()` deleted that user's ID Tokens, so every other RP's `id_token_hint`
  referred to an IDToken that no longer existed and their logout requests failed with HTTP 400 and
  never reached their `post_logout_redirect_uri`. A verified hint whose IDToken is gone is now
  distinguished from one that could not be verified, and the requesting RP is recovered from the
  token's verified `aud` claim so that the `client_id` and `post_logout_redirect_uri` checks still
  apply.
* #1816 `RefreshToken.token_checksum` is now unique. `AbstractRefreshToken.Meta` declared
  `unique_together = ("token_checksum", "revoked")`, which enforced nothing: live rows have
  `revoked IS NULL` and every supported backend treats NULLs as distinct in a unique index,
  so any number of live refresh tokens could share one token value — while for revoked rows
  it only forbade two revoked at the identical microsecond. Since a refresh token value is
  the sole lookup key, duplicates left nothing to say which row a presented token meant.
  `revoked` leaves the key entirely, so the constraint is a plain unique index enforced
  identically on every backend, and the multi-row workarounds in `revoke_token` and
  `validate_refresh_token` collapse into single-row lookups.

  **Run `python manage.py migrate`.** Migration
  `0023_refreshtoken_unique_token_checksum` deletes refresh tokens that share a token value
  before applying the constraint, keeping the live row where there is one (so no active
  client is logged out) and otherwise the most recently created row. Deleting refresh
  tokens does not cascade into access tokens (`AccessToken.source_refresh_token` is
  `SET_NULL`). **Swapped refresh token models need their own migration:** the schema
  operations are skipped for a swapped model and the deduplication deliberately no-ops, so
  run `makemigrations` for your app and add an equivalent cleanup if your rows may contain
  duplicates.

  A duplicate can now only arise from a custom `REFRESH_TOKEN_GENERATOR` that returns an
  already-stored value; `_create_refresh_token` logs that and raises `InvalidGrantError`, so
  the token endpoint answers `400 invalid_grant` rather than raising a 500.
* An RFC 7592 `PUT` switching a dynamically registered client whose secret is stored hashed to
  `token_endpoint_auth_method: client_secret_jwt` is now refused with `invalid_client_metadata`
  naming the RFC 7591 metadata, explaining that the secret cannot be recovered and a new client must
  be registered. It was refused before too, but with an error naming the model fields
  `client_secret` and `hash_client_secret`.

### Security
* #1451 The token introspection endpoint could be called by a caller that had not really
  authenticated, contrary to
  [RFC 7662 section 4](https://datatracker.ietf.org/doc/html/rfc7662#section-4), which requires the
  authorization server to authenticate the protected resources that call it so that the endpoint
  cannot be used to scan for tokens
  ([section 2.1](https://datatracker.ietf.org/doc/html/rfc7662#section-2.1) requires some form of
  authorization, such as client authentication or a separate access token). The validator
  authenticates a public client without a secret when the request carries
  `grant_type=urn:ietf:params:oauth:grant-type:device_code`, so anyone who knew a public client's
  `client_id` could introspect any token. Operators also had no way to keep a client from
  introspecting.

  On the client-authentication path (HTTP Basic, body credentials or an RFC 7523 client
  assertion) the authenticated client must now be confidential and have the new
  `can_introspect` flag. On the bearer path the token must carry the `introspection` scope, as
  before, and the client it was issued to, public or confidential, must have `can_introspect`.
  Refused callers get the same bare `403` as unauthenticated ones. `can_introspect` is an opt-out
  capability: it defaults to `True` and every way of creating an application keeps that default.
  [RFC 7662 section 4](https://datatracker.ietf.org/doc/html/rfc7662#section-4) recommends
  answering only callers specifically authorized to introspect; to follow it, turn
  `can_introspect` off, in the admin or with `createapplication --no-can-introspect`, for every
  application except your resource servers. A future release may also require the introspecting
  client to be an audience of the token, as the Red Hat build of Keycloak 26.4.12 does; that is
  planned as a follow-up.

  Clients that register themselves (DCR, CIMD, or the self-service registration view) keep the
  default too. Where anyone can register a client, anyone can therefore get one that introspects
  straight away, so the authentication requirement does not stop token scanning; see "Introspection
  when registration is open" in `docs/resource_server.rst` for turning the flag off as such clients
  register, and for those that registered before.

  **This refuses callers that used to be answered.** Check your resource servers before upgrading:
  - A public client can no longer introspect through client authentication: neither through the
    device-code shortcut with no secret, nor by presenting a secret.
  - A custom `OAUTH2_BACKEND_CLASS` whose `authenticate_client()` returns `True` without
    `OAuthLibCore.authenticate_client_request()` recording the client during that call, or after
    `OAuthLibCore` refused the client, authorizes nobody (logged at `WARNING`, once per backend
    class per process). The endpoint calls the backend's own `authenticate_client()` and
    authorizes the client recorded while it ran, so a backend subclassing `OAuthLibCore` keeps
    working as long as its `authenticate_client()` calls `super().authenticate_client(request)`
    (or `self.authenticate_client_request(request)`) or returns `False`.
  - On the bearer path, access tokens with no application are refused: tokens created by hand
    without one, and the tokens a resource server configured with
    `RESOURCE_SERVER_INTROSPECTION_URL` caches from a remote introspection response, which it
    stores with no application.
  - On the bearer path, tokens accepted by a custom `OAUTH2_VALIDATOR_CLASS` whose
    `validate_bearer_token()` sets neither `request.access_token` to an object with an
    `application` nor `request.client` are refused; for example, a validator that keeps a JWT's
    claims in `request.access_token`. It must set `request.client` or
    `request.access_token.application` to an instance of the Application model; when
    `request.access_token` has an `application` attribute, that attribute decides, even if it is
    `None`.
  - Any application whose `can_introspect` an operator turns off is refused on both paths.

  A form configured through `APPLICATION_FORM_CLASS` must not expose `can_introspect`, neither
  through `Meta.fields = "__all__"` nor through `Meta.exclude`, or an owner can turn back on a flag
  an operator turned off.
* #1892 Denying consent (and the consent-form `invalid_target` error) no longer redirects to a
  `redirect_uri` that is not absolute or not registered for the client. Such requests get a
  non-redirecting `invalid_request` error page, as oauthlib does on the approval path
  ([RFC 6749 §4.1.2.1](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1)).
  The impact is low: the consent form is a CSRF-protected POST, so another site cannot submit
  a tampered `redirect_uri` for a signed-in resource owner. A custom `OAUTH2_BACKEND_CLASS` that
  overrides `create_authorization_response` must redirect a denial to the URI returned by the new
  `OAuthLibCore.validate_authorization_redirect_uri()` (the client's default redirect URI when the
  request has none), not to `credentials["redirect_uri"]`, to keep this fix.

## [3.4.2] - 2026-12-03

This release makes the **device authorization grant (RFC 8628) work with oauthlib 4.0.1**, which
broke it: since oauthlib 4.0.1 was released on 2026-10-31, both the device authorization endpoint
and the token endpoint's device code polls have failed with HTTP 500. With oauthlib 4.0.1 and
later, some device flow errors change (an unknown `device_code` is now `invalid_grant`, and a scope
the application may not use is now `invalid_scope`), so if you use the device flow, read
**"Upgrading to 3.4.2"** in the Upgrading guide. Nothing changes for deployments that do not use
the device flow, and there are no migrations.

### Fixed
* #1950 The device authorization grant (RFC 8628) works with oauthlib 4.0.1, which broke it in two
  places. The device authorization endpoint answered every request with HTTP 500, because oauthlib
  now adds the scopes it resolved to its response as a `scope` key, which RFC 8628 section 3.2 does
  not define and the view passed on to `DeviceCodeResponse`; the grant now stores that scope and the
  device gets the same response as before. The token endpoint then failed the poll with HTTP 500,
  because oauthlib now asks the validator for the device code's status through the new
  `validate_device_code(client_id, code, request)` hook, which `OAuth2Validator` did not implement.
  It now looks the grant up by `device_code` and the authenticated `client_id`, reports
  `authorization_pending`, `access_denied` or `expired_token` (marking the grant expired) as
  `TokenView` did, and for an authorized grant sets the approving user and the stored scopes on the
  request. The grant's scopes are what the user approved, so they also replace a `scope`
  parameter sent with the poll (RFC 8628 section 3.4 defines none), and a grant approved without
  scopes yields a token without scopes: oauthlib takes an empty scope set for an absent one and
  falls back to the poll's `scope` and then the client's default scopes, so
  `OAuth2Validator.get_default_scopes()` answers with the grant's own scopes while a device code
  grant is redeemed (`request.device_grant`), on every oauthlib. What the device sees depends on
  the installed oauthlib:
  * oauthlib 4.0.1 and later: the grant stores the scope oauthlib resolved (none when oauthlib
    resolved none) instead of asking the scopes backend again. `TokenView` leaves the poll to
    oauthlib and the hook, so an unknown
    `device_code`, or one issued to another client, is answered with `invalid_grant` (HTTP 400,
    RFC 6749 section 5.2) instead of HTTP 404 `device_not_found`, and a device cannot learn the
    state of another client's grant. The device authorization endpoint validates `scope`, so a
    scope the application may not use (or a whitespace-only one) is answered with `invalid_scope`,
    as the authorization endpoint already did, instead of being stored on the grant. The default
    `OAUTH_PRE_TOKEN_VALIDATION` validator no longer raises on an unknown `device_code`.
  * oauthlib 4.0.0 and earlier: `TokenView` keeps checking the grant itself, as before, and now
    also checks its deadline: a poll after the grant's `expires` gets `expired_token` (RFC 8628
    section 3.5) instead of `authorization_pending`, and an authorized grant can no longer be
    exchanged for tokens after its deadline (#1938).

## [3.4.1] - 2026-08-21

This release is dominated by **security hardening of redirect URI matching, token revocation and
refresh token handling**. Several entries below change behavior that was previously accepted, and
they are spread across *Fixed* and *Security*: the **"Upgrading to 3.4.1"** section of the
Upgrading guide collects everything you need to act on in one place, so start there. Of particular
note: redirect URIs are now matched exactly per
[RFC 9700 §2.1](https://datatracker.ietf.org/doc/html/rfc9700#section-2.1), so a request may no
longer carry query parameters, path parameters, credentials or a fragment that the registered URI
does not have; `REFRESH_TOKEN_EXPIRE_SECONDS`, where set, is now enforced when a refresh token is
presented rather than only by the `cleartokens` sweep; and the built-in templates now link a
stylesheet shipped with the package instead of a CDN, so run `collectstatic` or the pages render
unstyled.

### Added
* #681 Redirect URI mismatches are now diagnosed on the `oauth2_provider` logger at `DEBUG`,
  reporting the requested URI, every registered candidate it was compared against, and which
  component of each one differed (scheme, hostname, port, path, query). The same detail is
  emitted for `post_logout_redirect_uri` and for the token endpoint's comparison against the
  URI recorded on the grant. The error response is unchanged: the registered URIs are never
  disclosed to the requester, only to the server's log. See "Debugging redirect URI
  mismatches" in the documentation. Note that `AbstractApplication.redirect_uri_allowed()`
  and `post_logout_redirect_uri_allowed()` now call the new `check_redirect_to_uri_allowed()`
  (same verdict, plus the mismatch reasons) instead of `redirect_to_uri_allowed()`, so code
  that wrapped or patched the latter to influence those methods must target the former.
* #634 A system check (`oauth2_provider.W011`) that warns when the `AccessToken` and
  `RefreshToken` models are swapped into different apps, and a new
  "Extending the token models" documentation section explaining how to swap the
  interrelated token models together.
* #1623 Documentation ("Content Security Policy and the authorization form") on completing
  the authorization-code flow under a strict `form-action` Content Security Policy, which
  Chromium enforces against the post-authorization redirect to the client's `redirect_uri`.
* #410 Documentation ("Resource scope syntax") clarifying that `TokenHasResourceScope`
  checks each `required_scopes` entry suffixed with the `READ_SCOPE`/`WRITE_SCOPE` setting
  value (defaults `read`/`write`, e.g. `music:read`, `music:write`), so a bare `music` scope
  is rejected; with the default settings-based scopes backend the suffixed scopes must be
  declared in `SCOPES`.
* #1157 An "Upgrading" documentation page collecting the breaking changes and upgrade steps for
  every release that needs them — 2.0, 3.0 and this release — linked from the documentation index,
  so upgrade guidance is discoverable outside the CHANGELOG. A release that asks nothing of you has
  no section there, so a gap between two versions is an answer rather than an omission.
* #452 Documentation ("Custom scopes backend") explaining how to replace the default
  settings-driven scopes backend via `SCOPES_BACKEND_CLASS`, including a worked model-based
  example that stores scopes in the database.
* #1045 Tutorial ("Managing applications and tokens in the Django admin") walking through the
  admin site for applications and issued tokens, including client-secret hashing, credential
  masking, and that tokens cannot be created by hand.
* #403 Translatable (`gettext_lazy`) `verbose_name` labels on every field of the
  `Application`, `Grant`, `AccessToken`, `RefreshToken`, `IDToken` and `DeviceGrant` models, so
  the Django admin and the authorization UI can be localized. Migration
  `oauth2_provider.0021_translatable_field_labels` records the label changes; it makes no
  database schema changes.
### Deprecated
* #1773 `JSONOAuthLibCore` (`OAUTH2_PROVIDER["OAUTH2_BACKEND_CLASS"]` set to
  `oauth2_provider.oauth2_backends.JSONOAuthLibCore`) is deprecated and now emits a
  `DeprecationWarning`. It makes the OAuth token, introspection, and
  revocation endpoints read `application/json` bodies, but those endpoints are defined to
  use `application/x-www-form-urlencoded` (RFC 6749, RFC 7662, RFC 7009); the JSON mode is
  non-standard and breaks interoperability with spec-compliant clients. It is scheduled for
  removal in 4.0.
### Changed
* #1343 `Application.clean()` now reports its validation errors per field instead of as
  non-field errors, and reports all of them at once instead of stopping at the first
  problem. The application forms (the built-in registration/edit views and the Django
  admin) render each message next to the offending input — a rejected redirect URI on
  `redirect_uris`, a non-https CORS origin on `allowed_origins`, an unusable algorithm on
  `algorithm`, and the HS256 client-secret conflicts on `client_secret` /
  `hash_client_secret`. `ValidationError.message_dict` is keyed by those field names, so
  callers of `Application.full_clean()` (including dynamic client registration and CIMD)
  now surface the field name alongside the message. A custom `ModelForm` that omits one of
  those fields still gets the message as a non-field error, provided it subclasses
  `oauth2_provider.forms.ApplicationForm`.
* #730 The templates shipped with the toolkit no longer load Bootstrap 2.3.2 from a
  third-party CDN. `oauth2_provider/base.html` now links a small stylesheet distributed
  with the package (`static/oauth2_provider/css/oauth2_provider.css`), which also absorbs
  the inline `<style>` block that template carried. The built-in pages therefore render in
  air-gapped installs and under a strict Content Security Policy such as
  `default-src 'self'`, which blocks a foreign style host and an inline style block alike,
  and the authorization page no longer makes an unpinned (no Subresource Integrity)
  third-party request while the user is making a consent decision. The stylesheet is served
  through `staticfiles`, so run `collectstatic` for the pages to be styled. The Bootstrap 2
  class names used by the templates are unchanged, and the `css` block of `base.html` is
  still the supported way to substitute your own styles.
* The `AccessToken` and `RefreshToken` admins now invalidate tokens through a **"Revoke selected"**
  action instead of raw delete (delete is disabled on those two admins). A raw delete of an access
  token left its bound refresh token behind (`RefreshToken.access_token` is `SET_NULL`) — an orphan
  that could still mint new access tokens — and a raw delete of a refresh token discarded the
  revoked tombstone that `REFRESH_TOKEN_REUSE_PROTECTION` relies on. The revoke action invalidates
  the whole token family consistently; expired rows are still pruned by `cleartokens`. `Grant` and
  `IDToken` admins keep the default delete. The access-token revoke logic is now a single shared
  `oauth2_provider.models.revoke_access_token()` helper used by the admin action, the `/revoke/`
  endpoint, and `AuthorizedTokenDeleteView`.
* #522 The `cleartokens` management command now prints a warning to stderr when
  `REFRESH_TOKEN_EXPIRE_SECONDS` is unset (or `0`), explaining that only revoked and
  orphaned refresh tokens are removed and that expired access/ID tokens still bound to a
  refresh token are retained until that refresh token is gone. The management-command docs
  were clarified to match.
* #746 Revoking an access token (via the RFC 7009 `/revoke/` endpoint) now also revokes
  the refresh token bound to it, matching the admin "delete access token" view and
  RFC 7009 §2.1. Previously the refresh token survived and could immediately mint a new
  access token, defeating the revocation and leaving the refresh token an active "orphan"
  (its `access_token` foreign key is `SET_NULL`). Whether a refresh token may survive
  access-token revocation will become a configurable policy in 4.0.
* #1715 Security guidance in the settings reference: recommend a finite
  `REFRESH_TOKEN_EXPIRE_SECONDS` as defense-in-depth (rotation remains the primary
  mitigation), and document why `OIDC_RP_INITIATED_LOGOUT_ACCEPT_EXPIRED_TOKENS` defaults
  to `True` (the `id_token_hint` is a previously issued token per OIDC RP-Initiated Logout)
  and how to harden it.
### Fixed
* The system check that verifies the `AccessToken`, `IDToken`, and `RefreshToken` models are
  routed to a single database is now registered under the `models` tag instead of `database`.
  Django 6.1 stopped running `database`-tagged checks unless a database alias is passed
  explicitly (`manage.py check --database default`), because such checks may do more than
  static analysis; this one only asks the configured routers where the token models would be
  written and never opens a connection, so under the old tag a plain `manage.py check` would
  have silently stopped reporting a cross-database token configuration on Django 6.1.
* #1809 `REFRESH_TOKEN_REUSE_PROTECTION` now revokes a compromised token family as a set
  instead of one row at a time. A rotating client keeps every refresh token it has ever been
  issued in the same family, so the old per-row loop cost one `SELECT ... FOR UPDATE` round
  trip per token in the family, paid again on every replay of the stale token: a client stuck
  on a retry timer could hold a worker and a database connection for tens of seconds per
  request. The sweep now runs in a fixed number of queries whatever the size of the family,
  through the new `AbstractRefreshToken.revoke_family()`, and `token_family` is indexed
  (migration `0022_refreshtoken_token_family_index`) so it no longer scans the whole refresh
  token table. What gets revoked is unchanged: every live member of the family, and the
  family's access tokens. If you swap in your own refresh token model, run `makemigrations` to
  pick up the index, and if you override `revoke()` override `revoke_family()` to match.
* #1796 Redirect URIs using an RFC 8252 §7.1 private-use URI scheme can now be registered.
  Such a scheme has no naming authority, so only a single slash follows it
  (`com.example.app:/oauth2redirect`), but `Application.clean()` reassembled every URI with
  `://` before validating and rejected the result with "Enter a valid URL." — leaving native
  apps no way to register the form the RFC prescribes and their clients actually send. The
  double-slash variant was not a workaround: the two spellings parse to different hostnames
  and produce `redirect_uri_mismatch` against each other. Schemes that require an authority
  (`http`, `https`, `ws`, `wss`, `ftp`) must still include a host, and the redundant
  `com.example.app:///oauth2redirect` and rootless `com.example.app:oauth2redirect` spellings
  are rejected so that each callback has one canonical registration (RFC 9700 §2.1).
  **Upgrade note:** the rootless spelling was previously accepted, but the same reassembly
  rewrote it to `com.example.app://oauth2redirect` — registering `oauth2redirect` as a
  *hostname*, which no client matches. It is now rejected at registration instead of being
  silently reinterpreted; re-register any such URI in the single-slash form.
* #1796 `redirect_to_uri_allowed()` no longer raises `AttributeError` when
  `ALLOW_URI_WILDCARDS` is enabled and a redirect URI has no hostname, as is the case for
  private-use URI scheme redirects.
* #746 `REFRESH_TOKEN_EXPIRE_SECONDS` is now enforced when a refresh token is presented,
  not only by the `cleartokens` (`clear_expired`) cleanup job. Previously a refresh token
  past its configured lifetime kept working until a cleanup sweep happened to remove it —
  or forever, if `cleartokens` was never scheduled. Expiry is idle-based: a refresh token
  is rejected `REFRESH_TOKEN_EXPIRE_SECONDS` after its access token expires (the deadline
  slides forward on every refresh), so actively-used tokens are unaffected. The default
  (`REFRESH_TOKEN_EXPIRE_SECONDS = None`) still never expires refresh tokens. **Upgrade
  note:** deployments that set `REFRESH_TOKEN_EXPIRE_SECONDS` may see idle refresh tokens
  that are already past their lifetime rejected on upgrade, forcing those clients to
  re-authenticate.
* #746 `clear_expired()` now reclaims "orphaned" refresh tokens — non-revoked refresh
  tokens whose access token was deleted out of band, leaving `access_token` `NULL`. The
  previous `access_token__expires__lt` join could never match a `NULL` access token, so
  such rows could remain in the database indefinitely.
* #1687 Reusing a refresh token within `REFRESH_TOKEN_GRACE_PERIOD_SECONDS` no longer
  raises `AttributeError: 'NoneType' object has no attribute 'token'` (HTTP 500) when the
  access token previously minted from that refresh token still exists but its own refresh
  token has since been removed — e.g. by `clear_expired` or a concurrent rotation.
  `_save_bearer_token` now re-issues a refresh token bound to the surviving access token
  instead of dereferencing the missing one (creating a fresh access token there would
  violate the one-to-one `AccessToken.source_refresh_token` relation).
* #958 Return a spec-compliant 400 instead of raising an uncaught `AssertionError`
  (HTTP 500) when an application without any registered `redirect_uris` (e.g. a
  `client_credentials` application) is driven through a flow that needs a default
  redirect URI. `Application.default_redirect_uri` now raises
  `oauthlib`'s `MissingRedirectURIError`, consistent with the multiple-URI case.
* #1260 `OAuth2Validator.validate_bearer_token` now rejects a token whose
  application is not usable (`Application.is_usable()` returns `False`) with an
  `invalid_token` error, mirroring the check the issuance path already performs
  in `_load_application`. The default `is_usable()` returns `True`, so this only
  affects swapped Application models that override it.
* #1169 The DRF `TokenHasScope` and `TokenMatchesOASRequirements` permissions now
  deny (return `False`) and log a warning, instead of raising an `AssertionError`
  (HTTP 500), when `request.auth` is not an OAuth2 access token. This lets them be
  composed with other permission classes (e.g. OR-ed) without a non-OAuth2 token
  turning into a server error.

### Security
* #1819 The device authorization flow's confirmation and status views now act only on a device
  grant that belongs to the signed-in user. `DeviceUserCodeView` claims a pending grant for the
  user who enters the `user_code`, but `DeviceConfirmView` and `DeviceGrantStatusView` looked the
  grant up by `client_id` and `user_code` alone. Any *other* authenticated user who learned that
  short, human-readable code — it is displayed on the device's screen for a person to read and
  type — could therefore approve the pending authorization, handing the device tokens bound to
  the account of the user who entered it, or deny it, or read its status page. RFC 8628 §3.3 has
  the user who is being asked to authorize the device grant that authorization. Both views now
  filter on `user=request.user` and return `404` to anyone else; a grant that has not yet been
  claimed through the user-code step likewise can no longer be confirmed by navigating straight
  to the confirmation URL.
* #1816 A refresh token that was **deliberately revoked** is no longer honored inside
  `REFRESH_TOKEN_GRACE_PERIOD_SECONDS`. The grace window exists to shield the token a
  client retries when it did not receive the rotated response, but `revoked` records both
  that supersession *and* a deliberate revocation (the RFC 7009 `/revoke/` endpoint,
  `AuthorizedTokenDeleteView`, the admin, RP-initiated logout, revoking the bound access
  token), and validation could not tell them apart. A revoked token was therefore usable
  for the length of the window, contrary to
  [RFC 7009 §2.1](https://datatracker.ietf.org/doc/html/rfc7009#section-2.1) ("the
  invalidation takes place immediately, and the token cannot be used again after the
  revocation"). With `ROTATE_REFRESH_TOKEN = False` it was additionally re-issued as a new
  live row carrying the same token value, bringing the repudiated credential back to life
  in the database. The two are now distinguished by whether the token was ever consumed to
  mint a successor access token. A genuine rotation retry inside the window is unaffected,
  and deployments on the default `REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 0` were never
  exposed.

  This generalizes a test that previously applied only when
  `REFRESH_TOKEN_REUSE_PROTECTION` was enabled, so it is also a behavior change with reuse
  protection off: a superseded token whose successor access token has since been deleted is
  now rejected inside the window rather than accepted.
* Redirect URIs are now matched exactly, as
  [RFC 9700 §2.1](https://datatracker.ietf.org/doc/html/rfc9700#section-2.1) requires
  ("authorization servers MUST utilize exact string matching except for port numbers in
  localhost redirection URIs of native apps") and OpenID Connect Core §3.1.2.1 restates
  via RFC 3986 §6.2.1 Simple String Comparison. Four deviations are closed, each of which
  let a request differ from the registered URI while still matching it:
  * A request could carry **query parameters that were never registered** — the check
    tested that the registered query was a *subset* of the requested one. An attacker
    could append parameters to an otherwise-legitimate `redirect_uri` and have the
    authorization server reflect them into the client's callback alongside the
    authorization code, the redirect-URI manipulation class described in
    [RFC 9700 §4.1](https://datatracker.ietf.org/doc/html/rfc9700#section-4.1).
  * A request could carry **path parameters** (`https://example.com/cb;evil=1`). `urlparse()`
    peels `;params` off the last path segment into a separate attribute, and only `.path`
    was compared, so these smuggled data to the callback the same way extra query
    parameters did. Matching now uses `urlsplit()`, which leaves them in the path.
  * A request could carry **credentials** (`https://evil@example.com/cb`). Only `.hostname`
    was compared, so userinfo rode along unnoticed. Credentials are not part of a
    registered callback and are now rejected on either side.
  * A request could carry a **fragment**, which `urlparse()` split off before comparison,
    so `https://example.com/cb#x` matched a registered `https://example.com/cb`.
    [RFC 6749 §3.1.2](https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2) states
    the endpoint URI MUST NOT include a fragment component. A bare trailing `#` is an
    empty fragment component and is rejected too; a percent-encoded `%23` is not a
    fragment delimiter and is unaffected.

  Registration is tightened to match: `AllowedURIValidator` tested the *parsed* fragment,
  which is empty both for a URI with no fragment and for one ending in a bare `#`, so
  `https://example.com/cb#` was accepted at save time. With matching now denying any `#`,
  such a registration would be stored and then never authorize anything; it is rejected
  up front instead. Registering a URI ending in `#` now raises a `ValidationError` where
  it previously succeeded.

  Case-insensitive scheme/host comparison (RFC 3986 §6.2.2.1 normalization) and the
  RFC 8252 §7.3 loopback any-port exemption are unchanged; `ALLOW_URI_WILDCARDS` still
  opts out of exact host matching and remains flagged by `oauth2_provider.W009`/`E004`.

  **Upgrade note:** clients that pass per-request data through the `redirect_uri` query
  string will now be rejected — every query parameter must be registered, and in the same
  order. Register the full URI including its query, or move per-request data into the
  `state` parameter, which is what it is for. Applications whose registered
  `redirect_uris` already carry no query component are unaffected.
* #1510 Revoking an access token from the authorized-tokens page
  (`AuthorizedTokenDeleteView`) now also revokes the refresh token issued
  alongside it. Previously only the access token was deleted, leaving the
  refresh token usable to mint a fresh access token and defeating the
  revocation (a regression from 2.3.0). Per
  [RFC 7009 §2.1](https://datatracker.ietf.org/doc/html/rfc7009#section-2.1) an
  access token revocation may also revoke the respective refresh token; for a
  user-initiated revocation that is now the behavior.
* #1617 With `REFRESH_TOKEN_REUSE_PROTECTION` enabled, `REFRESH_TOKEN_GRACE_PERIOD_SECONDS`
  no longer extends the validity of a refresh token that is several generations old in
  the rotation chain. The grace period now only shields the *immediately preceding*
  refresh token (the token a client retries when it did not receive the rotated
  response); replaying an older, already-rotated-past token within the grace window is
  rejected and revokes the whole token family, instead of being honored (and, without a
  requested scope, minting a fresh token pair).
* #727 The token revocation endpoint (`/o/revoke_token/`) now only revokes tokens that
  were issued to the authenticated client. Previously it revoked any token matching the
  submitted value regardless of which application issued it, so a client could revoke
  another client's tokens. Per
  [RFC 7009 §2.1](https://datatracker.ietf.org/doc/html/rfc7009#section-2.1) the server
  verifies the token was issued to the client making the request; a token belonging to a
  different client is now left untouched and the endpoint still returns `200` (RFC 7009
  §2.2) without disclosing whether the token exists.
* #1799 RFC 7592 registration access tokens now honour `COMPLIANT_BCP_RFC9700_TOKEN_STORAGE`. The
  dynamic client registration views assigned the token straight onto the model instead of routing it
  through the storage path that honours the setting, so a deployment that had opted into hashed-at-rest
  storage still had this one token persisted in cleartext. The registration response and the management
  endpoint continue to return the token to its owner; only what is written to the database changes.

## [3.4.0] - 2026-07-23

The headline of this release is first-class support for the **Model Context Protocol (MCP)**
authorization server role.
MCP's authorization spec is built on a stack of modern OAuth RFCs,
and this cycle landed the whole stack: Authorization Server Metadata (RFC 8414) and Protected
Resource Metadata (RFC 9728) for discovery, Dynamic Client Registration (RFC 7591 / RFC 7592) and
OAuth Client ID Metadata Documents (CIMD) so clients can register themselves, Resource Indicators
(RFC 8707) for audience-bound access tokens, and the OAuth 2.0 Security Best Current Practice
(RFC 9700) together with the RFC 9207 `iss` parameter. The RFC 9700 compliance gates double as a
configurable **OAuth 2.1 security posture** — they can reject the implicit and password grants and
enforce S256-only PKCE (legacy behavior by default in 3.4, scheduled to flip to compliant in 4.0).
The new `ALLOW_LOCALHOST_LOOPBACK` setting smooths the ephemeral-port loopback callback used by
native clients such as Claude Code, MCP Inspector, and mcp-remote.

Beyond MCP, the release adds a **Django Ninja** integration alongside the existing DRF support and
support for RP-Initiated Registration, lifts the 255-character cap on refresh tokens (mirroring the
access-token checksum scheme), makes `cleartokens` reclaim revoked refresh tokens sooner, and
harmonizes Bearer `Authorization` header parsing across the middleware.

It also carries a **batch of security fixes**: an unauthenticated open redirect from the
authorization endpoint (`prompt=none`), HS256 ID tokens being signed with the *hashed* client
secret, cleartext tokens and codes exposed in the Django admin, client secrets written to debug
logs, and predictable device-flow `user_code` generation. Longstanding operational bugs are fixed
too, including a multi-database `migrate` deadlock (#1591) and duplicate unique indexes that broke
fresh installs on Oracle and strict MySQL (#1656).

**Before upgrading**, read the breaking-changes section below: most items are `makemigrations`
steps for swapped models, but applications using the `HS256` signing algorithm now require
`hash_client_secret=False`.

### WARNING - POTENTIAL BREAKING CHANGES
* Applications using the `HS256` signing algorithm must now be configured with
  `hash_client_secret=False`. Previously such applications signed ID tokens with the hashed client
  secret, producing tokens that relying parties could not verify. `Application.clean()` now raises a
  `ValidationError` for `HS256` + `hash_client_secret=True`, and `Application.jwk_key` raises
  `ImproperlyConfigured` at signing time if the secret is hashed. To migrate an affected
  application, recreate it (or reset its secret) with `hash_client_secret=False` so the plaintext
  secret is stored and can be used as the shared HMAC key.
* Changes to the `AbstractRefreshToken` model require doing a `manage.py migrate` after upgrading.
* If you use a swapped refresh token model (`OAUTH2_PROVIDER_REFRESH_TOKEN_MODEL`) you will need to
  update your custom model with `manage.py makemigrations`. If your table already contains refresh
  tokens you must also backfill `token_checksum` with a data migration — adapt the batched backfill
  loop from `forwards_func` in
  `oauth2_provider/migrations/0015_refreshtoken_token_checksum.py` (dropping its swapped-model
  guard, the early return, and resolving your own model instead) and keep the same operation order:
  add nullable checksum → drop the old `("token", "revoked")` unique constraint → widen `token` to
  `TextField` → backfill → make checksum non-nullable → add the `("token_checksum", "revoked")`
  unique constraint.
* If you use a swapped application model (`OAUTH2_PROVIDER_APPLICATION_MODEL`), run
  `manage.py makemigrations` after upgrading: `AbstractApplication` gained a
  `registration_source` `CharField` (choices `manual`/`dcr`/`cimd`, default `manual`) to mark
  how an application was registered — for example via Dynamic Client Registration (#670). This
  replaces the never-released `dcr_created` `BooleanField`. Installs using the built-in Application
  model just need `manage.py migrate` (migration `0019`).
* If you use a swapped application model (`OAUTH2_PROVIDER_APPLICATION_MODEL`), run
  `manage.py makemigrations` after upgrading: for CIMD (#1742) `AbstractApplication` gained a
  nullable `cimd_expires_at` `DateTimeField`, and `client_id` widened from `max_length=100` to
  `255` so a metadata-document URL fits. Installs using the built-in Application model just need
  `manage.py migrate` (migration `0020`).
* If you use a swapped device grant model (`OAUTH2_PROVIDER_DEVICE_GRANT_MODEL`), run
  `manage.py makemigrations` after upgrading: the redundant field-level `unique=True` was removed
  from `AbstractDeviceGrant.device_code` (#1656), and `AbstractDeviceGrant.scope` changed from
  `CharField(max_length=64, null=True)` to a non-nullable `TextField(blank=True)` (#1693). When
  prompted for a default for existing NULL `scope` rows, provide the one-off default `""` —
  matching `oauth2_provider/migrations/0016_alter_devicegrant_scope.py`. Uniqueness remains enforced by the
  `<app_label>_<class>_unique_device_code` constraint. If you are doing a *fresh* install on
  Oracle (or a MySQL backend that raises warnings as errors), you must also regenerate — or
  hand-edit — your existing `CreateModel` migration for the swapped model, since it still declares
  both uniqueness rules and will fail the same way migration `0013` did.
* If you use a swapped access token model (`OAUTH2_PROVIDER_ACCESS_TOKEN_MODEL`) and have **not
  yet applied** the `0012_add_token_checksum` migration (i.e. you are upgrading from a version
  below 3.0), its `token_checksum` backfill now deterministically skips the swapped model — the
  schema operations in that migration never applied to swapped models, and the old backfill only
  worked when the ordering of your app's migrations happened to allow it. `migrate` logs a warning
  when the backfill is skipped and your table contains access tokens. Until `token_checksum` is
  backfilled those tokens will not validate; no data is lost, and tokens work again as soon as the
  checksum is populated. To backfill, add a data migration to your app (ordered after your
  migration that adds `token_checksum`): adapt the batched backfill loop from `forwards_func` in
  `oauth2_provider/migrations/0012_add_token_checksum.py`, dropping its swapped-model guard (the
  early return) and resolving your own model instead. You can check for affected rows with
  `YourAccessToken.objects.filter(token_checksum__isnull=True).exists()`. Installs that already
  applied `0012` (any 3.x deployment) are unaffected.

### Added
* #1373 Integration and docs for Django Ninja authentication
* #1546 Support for RP-Initiated Registration
* #1099 Add RFC 8414 OAuth 2.0 Authorization Server Metadata endpoint (`/.well-known/oauth-authorization-server`)
* #1743 Add RFC 9728 OAuth 2.0 Protected Resource Metadata endpoint (`/.well-known/oauth-protected-resource`), plus opt-in
  mixins/decorators (`ProtectedResourceMetadataMixin`, `protected_resource_metadata`) and a DRF authenticator
  (`OAuth2ProtectedResourceAuthentication`) that advertise it via the `resource_metadata` `WWW-Authenticate` challenge parameter
* #1635 Dynamic help text on the application `client_secret` field, warning users to copy the
  secret on creation and explaining it is hashed and unrecoverable when editing. The help text is
  shared by both the Django admin application form and the front-end register/edit views: the
  `ApplicationAdmin` uses `ApplicationForm`, and a shared `oauth2_provider/js/application_form.js`
  updates the text live as the `hash_client_secret` checkbox is toggled on either surface. The
  form also warns immediately when the `HS256` algorithm is selected while the client secret is —
  or will be — hashed, instead of only surfacing the error on save. (#1697, #1740)
* #670 Dynamic Client Registration Protocol (RFC 7591 / RFC 7592) — `DynamicClientRegistrationView` and
  `DynamicClientRegistrationManagementView` with configurable permission classes and registration access
  tokens. Dynamically registered applications are flagged with `AbstractApplication.registration_source`
  set to `"dcr"` and can be filtered in the Django admin.
* #1739 `ALLOW_LOCALHOST_LOOPBACK` setting to extend the RFC 8252 §7.3 any-port loopback exemption to `http://localhost` redirect URIs (opt-in, default `False`)
* #1742 Support for OAuth Client ID Metadata Documents (CIMD,
  `draft-ietf-oauth-client-id-metadata-document`). A client may present an `https` URL as its
  `client_id`; when `CIMD_ENABLED` is on the server fetches, validates and persists the metadata
  document as a public application (SSRF-hardened fetch, failure backoff and an in-flight fetch cap).
  Applications resolved this way carry `AbstractApplication.registration_source` set to `"cimd"`.
  Registration can be gated with `CIMD_REGISTRATION_PERMISSION_CLASSES` (default allow-all;
  `HostAllowlistCIMDPermission` restricts it to `CIMD_ALLOWED_HOSTS`), and the
  `clearcimdapplications` management command prunes expired CIMD applications that hold no live
  tokens. See `docs/cimd.rst`.
* #1751 Advertise the Dynamic Client Registration endpoint as `registration_endpoint` in the RFC 8414
  authorization server metadata document when `DCR_ENABLED` is on
* #1626 RFC 8707 "Resource Indicators" support
  - clients can optionally specify `resource` parameter during authorization or access token requests
  - Resource binding stored in Grant, AccessToken and RefreshToken models
  - Token introspection endpoint returns `aud` claim for tokens with resource indicators
* #1749 [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700) (OAuth 2.0 Security Best Current Practice) compliance
  gates, each controlled by a `COMPLIANT_BCP_RFC9700_<topic>` setting that defaults to `False` (current behavior,
  warns when the discouraged behavior is used) and is scheduled to default to `True` in 4.0 (enforces the
  compliant behavior): `COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT` (§2.1.2),
  `COMPLIANT_BCP_RFC9700_PASSWORD_GRANT` (§2.4), `COMPLIANT_BCP_RFC9700_PKCE_METHOD` (§2.1.1),
  `COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT` (§4.3.2), `COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS` (§4.4),
  and `COMPLIANT_BCP_RFC9700_TOKEN_STORAGE` (§4). Enforced behaviors are also removed from the RFC 8414
  authorization-server metadata and the OIDC discovery document, so both stay consistent with what the
  server accepts.
* #1749 [RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207) `iss` authorization-response parameter and the
  `authorization_response_iss_parameter_supported` metadata field (mix-up defense), gated by
  `COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS`.
* #1749 Config-validation gates for the RFC 9700 recommendations expressed through existing settings (the settings stay
  canonical; the gate only sets validation severity — insecure value → check Warning while the gate is `False`,
  check Error once it is `True`): `COMPLIANT_BCP_RFC9700_REFRESH_TOKEN`
  (`REFRESH_TOKEN_REUSE_PROTECTION`, §4.14.2), `COMPLIANT_BCP_RFC9700_REDIRECT_URI_SCHEME`
  (`ALLOWED_REDIRECT_URI_SCHEMES`, §2.1), `COMPLIANT_BCP_RFC9700_REDIRECT_URI_MATCHING`
  (`ALLOW_URI_WILDCARDS`, §4.1.1), and `COMPLIANT_BCP_RFC9700_PKCE_REQUIRED` (`PKCE_REQUIRED`, §2.1.1).
* #1749 A `--deploy` security system check that flags every RFC 9700 recommendation currently on a non-compliant value
  (warnings `oauth2_provider.W001`–`W010`, errors `oauth2_provider.E002`–`E005` when the corresponding
  config-validation gate is enabled), plus an error (`oauth2_provider.E001`) for the incompatible combination of
  hashed token storage and a non-zero `REFRESH_TOKEN_GRACE_PERIOD_SECONDS`.
* #1749 New `docs/security.rst` page mapping each RFC 9700 recommendation to the corresponding setting. The demo IdP
  exposes every gate as an `OAUTH2_PROVIDER_COMPLIANT_BCP_RFC9700_*` environment variable so the Docker image and the
  e2e suite can exercise both gate positions.
* #1660 Extract the `HttpRequest` creation in `OAuth2Validator.validate_user` into an overridable
  `build_http_request` method, so subclasses can pass extra attributes through to their authentication backends.

### Changed
* #1732 Bearer `Authorization` header parsing is now harmonized across the codebase via a shared
  `oauth2_provider.utils.parse_bearer_token` helper implementing RFC 7235 / RFC 6750 semantics.
  As a result, `OAuth2TokenMiddleware` and `OAuth2ExtraTokenMiddleware` now accept the scheme
  case-insensitively (e.g. a lowercase `bearer` header, which is RFC-correct, is no longer
  ignored) and no longer mis-parse non-Bearer schemes that merely start with `Bearer`
  (e.g. `BearerX token` was previously treated as a Bearer token and is now rejected).
* #1688 `cleartokens` now removes revoked refresh tokens once `REFRESH_TOKEN_GRACE_PERIOD_SECONDS`
  has passed, instead of keeping them until `REFRESH_TOKEN_EXPIRE_SECONDS`. When
  `REFRESH_TOKEN_REUSE_PROTECTION` is enabled, revoked tokens are still kept until they expire so
  that token reuse can be detected.
* #1601 `RefreshToken.token` is now a `TextField` and lookups use a new SHA-256 `token_checksum`
  field, removing the 255 character limit so long refresh tokens (e.g. Microsoft's JWT refresh
  tokens) are supported. This mirrors the `AccessToken.token_checksum` approach introduced in 3.0.0
  (#1447). The revocation endpoint also looks up access tokens by checksum now, restoring an indexed
  lookup there.
* #1652 The `0012_add_token_checksum` backfill now computes checksums in batched `bulk_update`
  calls (1000 rows per statement) instead of saving each access token individually, sharply
  reducing how long the migration locks the access token table on large installations. Running
  `cleartokens` before upgrading is still the best preparation for tables with many expired
  tokens. See the warning above if you use a swapped access token model.

### Deprecated
* #1749 Using the OAuth 2.0 implicit grant, the resource owner password credentials grant, the PKCE `plain`
  `code_challenge_method`, or an access token in the URI query string now emits a `DeprecationWarning`, per
  [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700). Each is gated by the corresponding
  `COMPLIANT_BCP_RFC9700_*` setting, whose default is scheduled to flip to `True` (enforcing rejection) in 4.0.
* #1700 Deprecate the `AUTHENTICATION_SERVER_EXP_TIME_ZONE` setting. Token introspection `exp` values are
  Unix timestamps and are always interpreted as UTC per RFC 7662/RFC 7519. The setting still works
  for backwards compatibility but now emits a `DeprecationWarning` and will be removed in a future
  release.

### Fixed
* #1619 Accept wildcard `redirect_uris` whose hostname uses the double-dash form required for
  Netlify deploy-preview URLs (`https://*--sitename.netlify.app`). The validator previously stripped
  only a single leading hyphen after removing the `*`, leaving a hostname that began with `-` and was
  rejected by `URIValidator`; it now strips up to two leading hyphens while rejecting longer runs.
* #694 `ReadWriteScopedResourceMixin.__new__()` no longer forwards positional/keyword arguments to
  `object.__new__()`, which raised `TypeError: object.__new__() takes exactly one argument` when
  instantiating any view mixing this in with any argument at all — notably breaking Django REST
  Framework's `cls(**initkwargs)` view instantiation.
* #1006 A `client_id` or `username` containing a NUL (`\x00`) byte no longer causes a 500 error
  on database backends (e.g. PostgreSQL) that raise `ValueError` instead of executing the query;
  such values are now correctly treated as not matching any client/user.
* #1738 Fix the `rw_protected_resource` decorator accumulating the read/write scope on a shared list
  across requests. The required-scope list was built once at decoration time and appended to on
  every request, so after a write (`POST`) request the `write` scope stayed in the list and a
  subsequent read (`GET`) request with a read-only token was wrongly rejected. The behaviour was
  request-order dependent, not thread-safe, and also mutated a caller-supplied `scopes` list. The
  read/write scope is now added to a fresh per-request list.
* #1693 `AbstractDeviceGrant.scope` is now a `TextField(blank=True)` like the other grant and token
  models, instead of `CharField(max_length=64, null=True)`. 64 characters is well below the limits
  common in the broader OAuth ecosystem (Okta allows 1024, Google 2048), so longer scope strings
  no longer fail or get truncated in the device authorization flow. Existing rows with a NULL
  scope are backfilled to an empty string by migration `0016`.
* #1593 Use `pk` instead of `id` in `clear_expired()` and `RefreshToken.revoke()` so token models with a custom primary key field are supported.
* #1594 Fix introspection token expiry handling to consistently use UTC and avoid the deprecated
  `datetime.utcfromtimestamp`.
* #1696 Fix `auth_time` in oauth2 validator when user has never logged in.
* #1603 Honor user-overridden `OIDC_SERVER_CLASS` when `OIDC_ENABLED` is `True` and `OAUTH2_SERVER_CLASS` is not explicitly set; previously only the default was used in this fallback path.
* #1591 Fix `migrate` hanging on `0012_add_token_checksum` when a database router or
  multi-database configuration is in use. The `RunPython` data migrations in `0006` and `0012` now
  pin their queries to `schema_editor.connection.alias`, so the backfill runs on the connection
  performing the migration instead of being routed to a second connection that deadlocks against
  the migration transaction's own locks. This also makes both migrations backfill the correct
  database when migrating a non-default alias (`migrate --database=...`). Thanks to Igor Petrik for
  the diagnosis and fix.
* #1656 Remove the redundant `unique=True` on `DeviceGrant.device_code`, which duplicated the
  `unique_device_code` `UniqueConstraint` and created two identical unique indexes on the same
  column. Fresh installs failed on Oracle (`ORA-02261`) and on MySQL backends that raise database
  warnings as errors (`ER_DUP_INDEX`, 1831). Migration `0013` is fixed in place because the
  duplicate was created inside `CREATE TABLE`, so a follow-up migration could never fix fresh
  installs. Databases that already applied the old `0013` keep one harmless extra unique index;
  it can optionally be dropped by hand. Thanks to Febin Micheal Antony (#1659) and
  moscowmule2240 (#1718) for the fixes.

### Security
* #1734 Generate device-flow `user_code` values with the cryptographically secure `secrets` module
  instead of the predictable `random` module (Mersenne Twister). The `user_code` is a device
  authorization credential and must be unguessable per
  [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628) sections 5.1 and 5.2.
* #1735 Stop writing client secrets to the logs. On a failed client authentication, the `OAuth2Validator`
  logged the submitted `client_secret` (and, for Basic auth, the base64 `client_id:client_secret`
  credential string) at `DEBUG` level. These messages now log at most the `client_id` (when it is
  available; the base64/unicode decode-failure paths log a generic message with no credential), so
  password-equivalent client secrets and raw credential strings no longer leak into log files or
  aggregators.
* #1736 Stop exposing cleartext access tokens, refresh tokens, and authorization codes in the Django
  admin. The default `AccessTokenAdmin`, `RefreshTokenAdmin`, and `GrantAdmin` classes listed the
  raw `token`/`code` in `list_display` and included them in `search_fields`. Because these values
  are stored in cleartext, any staff user with view access saw replayable credentials, and
  searching placed them in the `?q=` query string (captured by access logs and browser history).
  The columns are now masked (last characters only) and are no longer searchable (search is
  available by application and user instead). The raw `token`/`code` field is also excluded from
  the admin change/view form, which showed the editable cleartext field to any staff user with view
  access; a masked read-only value is shown instead. Adding tokens/codes through the admin is now
  disabled (`has_add_permission` returns `False` on the `AccessToken`, `RefreshToken`, `Grant`, and
  `IDToken` admins) — these are issued by the OAuth flows and are not meant to be hand-created, and
  the add form would otherwise present an editable cleartext field. Relatedly, the `AccessToken`,
  `RefreshToken`, and `Grant` model `__str__` methods no longer return the raw token/code (which the
  admin renders in a row's change-page title and breadcrumbs, and which also appears in `repr()` and
  logs); they now return a `"<Model> #<pk>"` identifier.
* #1737 Fix HS256-signed ID tokens being signed with the *hashed* client secret. When an application
  used the `HS256` algorithm with `hash_client_secret=True` (the default), the ID token was signed
  with the stored password-hash string as the HMAC key instead of the shared client secret, so a
  relying party holding the real (plaintext) secret could never verify the signature — and a
  password hash was misused as a MAC key. `HS256` now requires `hash_client_secret=False`:
  `Application.clean()` rejects the combination, and `jwk_key` raises `ImproperlyConfigured`
  rather than emit an unverifiable token. `HS256` with an empty client secret is likewise rejected
  (an empty HMAC key would make ID tokens trivially forgeable). See the breaking-changes note above.
* #1719 Fix an unauthenticated open redirect from the authorization endpoint. A `prompt=none` request from
  an unauthenticated user was redirected to the supplied `redirect_uri` with a `login_required` error
  *before* the client and `redirect_uri` were validated, allowing an attacker to redirect a victim's
  browser to an arbitrary origin. The request is now validated against a registered client before any
  redirect, per [OpenID Connect Core 1.0 section 3.1.2.6](https://openid.net/specs/openid-connect-core-1_0.html#AuthError).
  Reported by Brian Lee (SSLab, Georgia Tech).

## [3.3.0] - 2025-05-21

### Added
* #1637 Support for Django 6.0
* #1642 Provide App Name and Scope in Device Confirmation View

### Removed
* #1636 Remove support for Python 3.8 and 3.9

### Fixed
* #1628 Fix inaccurate help_text on client_secret field of Application model
* #1674 Add `list_select_related` to `RefreshTokenAdmin` to avoid unbounded `JOIN` queries on the changelist
* #1621 Fix device code tokens getting the wrong scope.
* #1683 Fix swapped `DeviceGrant` model usage across the device authorization flow
* #1689 Fix invalid `Cache-Control` header value on the OIDC JWKS endpoint
* #1692 Fix consent violation and scope escalation.

## [3.2.0] - 2025-11-13
### Added
* Support for Django 5.2
* Support for Python 3.14 (Django >= 5.2.8)
* #1539 Add device authorization grant support

### Fixed
* #1252 Fix crash  when 'client' is in token request body
* #1496 Fix error when Bearer token string is empty but preceded by `Bearer` keyword.
* #1630 use token_checksum for lookup in _get_token_from_authentication_server

## [3.1.0] - 2025-10-03
**NOTE**: This is the first release under the new [django-oauth](https://github.com/django-oauth) organization. The project moved in order to be more independent and to bypass quota limits on parallel CI jobs we were encountering in Jazzband. The project will emulate Django Commons going forward in it's operation. We're always on the lookout for willing maintainers and contributors. Feel free to start participating any time. PR's are always welcome.

### Added
* #1506 Support for Wildcard Origin and Redirect URIs - Adds a new setting [ALLOW_URL_WILDCARDS](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#allow-uri-wildcards). This feature is useful for working with CI service such as cloudflare, netlify, and vercel that offer branch
deployments for development previews and user acceptance testing.
* #1586 Turkish language support added

### Changed
The project is now hosted in the django-oauth organization.

### Fixed
* #1517 OP prompts for logout when no OP session
* #1512 client_secret not marked sensitive
* #1521 Fix 0012 migration loading access token table into memory
* #1584 Fix IDP container in docker compose environment could not find templates and static files.
* #1562 Fix: Handle AttributeError in IntrospectTokenView
* #1583 Fix: Missing pt_BR translations


## [3.0.1] - 2024-09-07
### Fixed
* #1491 Fix migration error when there are pre-existing Access Tokens.

## [3.0.0] - 2024-09-05

### WARNING - POTENTIAL BREAKING CHANGES
* Changes to the `AbstractAccessToken` model require doing a `manage.py migrate` after upgrading.
* If you use swappable models you will need to make sure your custom models are also updated (usually `manage.py makemigrations`).
* Old Django versions below 4.2 are no longer supported.
* A few deprecations warned about in 2.4.0 (#1345) have been removed. See below.

### Added
* #1366 Add Docker containerized apps for testing IDP and RP.
* #1454 Added compatibility with `LoginRequiredMiddleware` introduced in Django 5.1.

### Changed
* Many documentation and project internals improvements.
* #1446 Use generic models `pk` instead of `id`. This enables, for example, custom swapped models to have a different primary key field.
* #1447 Update token to TextField from CharField. Removing the 255 character limit enables supporting JWT tokens with additional claims.
  This adds a SHA-256 `token_checksum` field that is used to validate tokens.
* #1450 Transactions wrapping writes of the Tokens now rely on Django's database routers to determine the correct
  database to use instead of assuming that 'default' is the correct one.
* #1455 Changed minimum supported Django version to >=4.2.

### Removed
* #1425 Remove deprecated `RedirectURIValidator`, `WildcardSet` per #1345; `validate_logout_request` per #1274

### Fixed
* #1444, #1476 Fix several 500 errors to instead raise appropriate errors.
* #1469 Fix `ui_locales` request parameter triggers `AttributeError` under certain circumstances

### Security
* #1452 Add a new setting [`REFRESH_TOKEN_REUSE_PROTECTION`](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#refresh-token-reuse-protection).
  In combination with [`ROTATE_REFRESH_TOKEN`](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#rotate-refresh-token),
  this prevents refresh tokens from being used more than once. See more at
  [OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-29#name-recommendations)
* #1481 Bump oauthlib version required to 3.2.2 and above to address [CVE-2022-36087](https://github.com/advisories/GHSA-3pgj-pg6c-r5p7).

## [2.4.0] - 2024-05-13

### WARNING
Issues caused by **Release 2.0.0 breaking changes** continue to be logged. Please **make sure to carefully read these release notes** before
performing a MAJOR upgrade to 2.x.

These issues both result in `{"error": "invalid_client"}`:

1. The application client secret is now hashed upon save. You must copy it before it is saved. Using the hashed value will fail.

2. `PKCE_REQUIRED` is now `True` by default. You should use PKCE with your client or set `PKCE_REQUIRED=False` if you are unable to fix the client.

If you are going to revert migration 0006 make note that previously hashed client_secret cannot be reverted!

### Added
* #1304 Add `OAuth2ExtraTokenMiddleware` for adding access token to request.
  See [Setup a provider](https://django-oauth-toolkit.readthedocs.io/en/latest/tutorial/tutorial_03.html#setup-a-provider) in the Tutorial.
* #1273 Performance improvement: Add caching of loading of OIDC private key.
* #1285 Add `post_logout_redirect_uris` field in the [Application Registration form](https://django-oauth-toolkit.readthedocs.io/en/latest/templates.html#application-registration-form-html)
* #1311,#1334 (**Security**) Add option to disable client_secret hashing to allow verifying JWTs' signatures when using
  [HS256 keys](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#using-hs256-keys).
  This means your client secret will be stored in cleartext but is the only way to successfully use HS256 signed JWT's.
* #1350 Support Python 3.12 and Django 5.0
* #1367 Add `code_challenge_methods_supported` property to auto discovery information, per [RFC 8414 section 2](https://www.rfc-editor.org/rfc/rfc8414.html#page-7)
* #1328 Adds the ability to [define how to store a user profile](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#define-where-to-store-the-profile).

### Fixed
* #1292 Interpret `EXP` in AccessToken always as UTC instead of (possibly) local timezone.
  Use setting `AUTHENTICATION_SERVER_EXP_TIME_ZONE` to enable different time zone in case the remote
  authentication server does not provide EXP in UTC.
* #1323 Fix instructions in [documentation](https://django-oauth-toolkit.readthedocs.io/en/latest/getting_started.html#authorization-code)
  on how to create a code challenge and code verifier
* #1284 Fix a 500 error when trying to logout with no id_token_hint even if the browser session already expired.
* #1296 Added reverse function in migration `0006_alter_application_client_secret`. Note that reversing this migration cannot undo a hashed `client_secret`.
* #1345 Fix encapsulation for Redirect URI scheme validation. Deprecates `RedirectURIValidator` in favor of `AllowedURIValidator`.
* #1357 Move import of setting_changed signal from test to django core modules.
* #1361 Fix prompt=none redirects to login screen
* #1380 Fix AttributeError in OAuth2ExtraTokenMiddleware when a custom AccessToken model is used.
* #1288 Fix #1276 which attempted to resolve #1092 for requests that don't have a client_secret per [RFC 6749 4.1.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.1)
* #1337 Gracefully handle expired or deleted refresh tokens, in `validate_user`.
* Various documentation improvements: #1410, #1408, #1405, #1399, #1401, #1396, #1375, #1162, #1315, #1307

### Removed
* #1350 Remove support for Python 3.7 and Django 2.2

## [2.3.0] 2023-05-31

### WARNING

Issues caused by **Release 2.0.0 breaking changes** continue to be logged. Please **make sure to carefully read these release notes** before
performing a MAJOR upgrade to 2.x.

These issues both result in `{"error": "invalid_client"}`:

1. The application client secret is now hashed upon save. You must copy it before it is saved. Using the hashed value will fail.

2. `PKCE_REQUIRED` is now `True` by default. You should use PKCE with your client or set `PKCE_REQUIRED=False` if you are unable to fix the client.

### Added
* Add Japanese(日本語) Language Support
* #1244 implement [OIDC RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
* #1092 Allow Authorization Code flow without a client_secret per [RFC 6749 2.3.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3.1)
* #1264 Support Django 4.2.

### Changed
* #1222 Remove expired ID tokens alongside access tokens in `cleartokens` management command
* #1267, #1253, #1251, #1250, #1224, #1212, #1211 Various documentation improvements

## [2.2.0] 2022-10-18

### Added
* #1208 Add 'code_challenge_method' parameter to authorization call in documentation
* #1182 Add 'code_verifier' parameter to token requests in documentation

### Changed
* #1203 Support Django 4.1.

### Fixed
* #1203 Remove upper version bound on Django, to allow upgrading to Django 4.1.1 bugfix release.
* #1210 Handle oauthlib errors on create token requests

## [2.1.0] 2022-06-19

### Added
* #1164 Support `prompt=login` for the OIDC Authorization Code Flow end user [Authentication Request](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
* #1163 Add French (fr) translations.
* #1166 Add Spanish (es) translations.

### Changed
* #1152 `createapplication` management command enhanced to display an auto-generated secret before it gets hashed.
* #1172, #1159, #1158 documentation improvements.

### Fixed
* #1147 Fixed 2.0.0 implementation of [hashed](https://docs.djangoproject.com/en/stable/topics/auth/passwords/) client secret to work with swapped models.

## [2.0.0] 2022-04-24

This is a major release with **BREAKING** changes. Please make sure to review these changes before upgrading:

### Added
* #1106 OIDC: Add "scopes_supported" to the [ConnectDiscoveryInfoView](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#connectdiscoveryinfoview).
  This completes the view to provide all the REQUIRED and RECOMMENDED [OpenID Provider Metadata](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).
* #1128 Documentation: [Tutorial](https://django-oauth-toolkit.readthedocs.io/en/latest/tutorial/tutorial_05.html)
  on using Celery to automate clearing expired tokens.

### Changed
* #1129 (**Breaking**) Changed default value of PKCE_REQUIRED to True. This is a **breaking change**. Clients without
  PKCE enabled will fail to authenticate. This breaks with [section 5 of RFC7636](https://datatracker.ietf.org/doc/html/rfc7636)
  in favor of the [OAuth2 Security Best Practices for Authorization Code Grants](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-2.1).
  If you want to retain the pre-2.x behavior, set `PKCE_REQUIRED = False` in your settings.py
* #1093 (**Breaking**) Changed to implement [hashed](https://docs.djangoproject.com/en/stable/topics/auth/passwords/)
  client_secret values. This is a **breaking change** that will migrate all your existing
  cleartext `application.client_secret` values to be hashed with Django's default password hashing algorithm
  and can not be reversed. When adding or modifying an Application in the Admin console, you must copy the
  auto-generated or manually-entered `client_secret` before hitting Save.
* #1108 OIDC: (**Breaking**) Add default configurable OIDC standard scopes that determine which claims are returned.
  If you've [customized OIDC responses](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#customizing-the-oidc-responses)
  and want to retain the pre-2.x behavior, set `oidc_claim_scope = None` in your subclass of `OAuth2Validator`.
* #1108 OIDC: Make the `access_token` available to `get_oidc_claims` when called from `get_userinfo_claims`.
* #1132: Added `--algorithm` argument to `createapplication` management command

### Fixed
* #1108 OIDC: Fix `validate_bearer_token()` to properly set `request.scopes` to the list of granted scopes.
* #1132: Fixed help text for `--skip-authorization` argument of the `createapplication` management command.

### Removed
* #1124 (**Breaking**, **Security**) Removes support for insecure `urn:ietf:wg:oauth:2.0:oob` and `urn:ietf:wg:oauth:2.0:oob:auto` which are replaced
  by [RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252) "OAuth 2.0 for Native Apps" BCP. Google has
  [deprecated use of oob](https://developers.googleblog.com/2022/02/making-oauth-flows-safer.html?m=1#disallowed-oob) with
  a final end date of 2022-10-03. If you still rely on oob support in django-oauth-toolkit, do not upgrade to this release.

## [1.7.1] 2022-03-19

### Removed
* #1126 Reverts #1070 which incorrectly added Celery auto-discovery tasks.py (as described in #1123) and because it conflicts
  with Huey's auto-discovery which also uses tasks.py as described in #1114. If you are using Celery or Huey, you'll need
  to separately implement these tasks.

## [1.7.0] 2022-01-23

### Added
* #969 Add batching of expired token deletions in `cleartokens` management command and `models.clear_expired()`
  to improve performance for removal of large numbers of expired tokens. Configure with
  [`CLEAR_EXPIRED_TOKENS_BATCH_SIZE`](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#clear-expired-tokens-batch-size) and
  [`CLEAR_EXPIRED_TOKENS_BATCH_INTERVAL`](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#clear-expired-tokens-batch-interval).
* #1070 Add a Celery task for clearing expired tokens, e.g. to be scheduled as a [periodic task](https://docs.celeryproject.org/en/stable/userguide/periodic-tasks.html).
* #1062 Add Brazilian Portuguese (pt-BR) translations.
* #1069 OIDC: Add an alternate form of
  [get_additional_claims()](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#adding-claims-to-the-id-token)
  which makes the list of additional `claims_supported` available at the OIDC auto-discovery endpoint (`.well-known/openid-configuration`).

### Fixed
* #1012 Return 200 status code with `{"active": false}` when introspecting a nonexistent token
  per [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662#section-2.2). It had been incorrectly returning 401.

## [1.6.3] 2022-01-11

### Fixed
* #1085 Fix for #1083 admin UI search for idtoken results in `django.core.exceptions.FieldError: Cannot resolve keyword 'token' into field.`

### Added
* #1085 Add admin UI search fields for additional models.

## [1.6.2] 2022-01-06

**NOTE: This release reverts an inadvertently-added breaking change.**

### Fixed

* #1056 Add missing migration triggered by [Django 4.0 changes to the migrations autodetector](https://docs.djangoproject.com/en/4.0/releases/4.0/#migrations-autodetector-changes).
* #1068 Revert #967 which incorrectly changed an API. See #1066.

## [1.6.1] 2021-12-23

### Changed
* Note: Only Django 4.0.1+ is supported due to a regression in Django 4.0.0. [Explanation](https://github.com/django-oauth/django-oauth-toolkit/pull/1046#issuecomment-998015272)

### Fixed
* Miscellaneous 1.6.0 packaging issues.

## [1.6.0] 2021-12-19
### Added
* #949 Provide django.contrib.auth.authenticate() with a `request` for compatibility with more backends (like django-axes).
* #968, #1039 Add support for Django 3.2 and 4.0.
* #953 Allow loopback redirect URIs using random ports as described in [RFC8252 section 7.3](https://datatracker.ietf.org/doc/html/rfc8252#section-7.3).
* #972 Add Farsi/fa language support.
* #978 OIDC: Add support for [rotating multiple RSA private keys](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#rotating-the-rsa-private-key).
* #978 OIDC: Add new [OIDC_JWKS_MAX_AGE_SECONDS](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#oidc-jwks-max-age-seconds) to improve `jwks_uri` caching.
* #967 OIDC: Add [additional claims](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#adding-claims-to-the-id-token) beyond `sub` to the id_token.
* #1041 Add a search field to the Admin UI (e.g. for search for tokens by email address).

### Changed
* #981 Require redirect_uri if multiple URIs are registered per [RFC6749 section 3.1.2.3](https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2.3)
* #991 Update documentation of [REFRESH_TOKEN_EXPIRE_SECONDS](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html#refresh-token-expire-seconds) to indicate it may be `int` or `datetime.timedelta`.
* #977 Update [Tutorial](https://django-oauth-toolkit.readthedocs.io/en/stable/tutorial/tutorial_01.html#) to show required `include`.

### Removed
* #968 Remove support for Django 3.0 & 3.1 and Python 3.6
* #1035 Removes default_app_config for Django Deprecation Warning
* #1023 six should be dropped

### Fixed
* #963 Fix handling invalid hex values in client query strings with a 400 error rather than 500.
* #973 [Tutorial](https://django-oauth-toolkit.readthedocs.io/en/latest/tutorial/tutorial_01.html#start-your-app) updated to use `django-cors-headers`.
* #956 OIDC: Update documentation of [get_userinfo_claims](https://django-oauth-toolkit.readthedocs.io/en/latest/oidc.html#adding-information-to-the-userinfo-service) to add the missing argument.


## [1.5.0] 2021-03-18

### Added
* #915 Add optional OpenID Connect support.

### Changed
* #942 Help via defunct Google group replaced with using GitHub issues

## [1.4.1] 2021-03-12

### Changed
* #925 OAuth2TokenMiddleware converted to new style middleware, and no longer extends MiddlewareMixin.

### Removed
* #936 Remove support for Python 3.5

## [1.4.0] 2021-02-08

### Added
* #917 Documentation improvement for Access Token expiration.
* #916 (for DOT contributors) Added `tox -e livedocs` which launches a local web server on `localhost:8000`
  to display Sphinx documentation with live updates as you edit.
* #891 (for DOT contributors) Added [details](https://django-oauth-toolkit.readthedocs.io/en/latest/contributing.html)
  on how best to contribute to this project.
* #884 Added support for Python 3.9
* #898 Added the ability to customize classes for django admin
* #690 Added pt-PT translations to HTML templates. This enables adding additional translations.

### Fixed
* #906 Made token revocation not apply a limit to the `select_for_update` statement (impacts Oracle 12c database).
* #903 Disable `redirect_uri` field length limit for `AbstractGrant`

## [1.3.3] 2020-10-16

### Added
* added `select_related` in intospect view for better query performance
* #831 Authorization token creation now can receive an expire date
* #831 Added a method to override Grant creation
* #825 Bump oauthlib to 3.1.0 to introduce PKCE
* Support for Django 3.1

### Fixed
* #847: Fix inappropriate message when response from authentication server is not OK.

### Changed
* few smaller improvements to remove older django version compatibility #830, #861, #862, #863

## [1.3.2] 2020-03-24

### Fixed
* Fixes: 1.3.1 inadvertently uploaded to pypi with an extra migration (0003...) from a dev branch.

## [1.3.1] 2020-03-23

### Added
* #725: HTTP Basic Auth support for introspection (Fix issue #709)

### Fixed
* #812: Reverts #643 pass wrong request object to authenticate function.
* Fix concurrency issue with refresh token requests (#[810](https://github.com/django-oauth/django-oauth-toolkit/pull/810))
* #817: Reverts #734 tutorial documentation error.


## [1.3.0] 2020-03-02

### Added
* Add support for Python 3.7 & 3.8
* Add support for Django>=2.1,<3.1
* Add requirement for oauthlib>=3.0.1
* Add support for [Proof Key for Code Exchange (PKCE, RFC 7636)](https://tools.ietf.org/html/rfc7636).
* Add support for custom token generators (e.g. to create JWT tokens).
* Add new `OAUTH2_PROVIDER` [settings](https://django-oauth-toolkit.readthedocs.io/en/latest/settings.html):
  - `ACCESS_TOKEN_GENERATOR` to override the default access token generator.
  - `REFRESH_TOKEN_GENERATOR` to override the default refresh token generator.
  - `EXTRA_SERVER_KWARGS` options dictionary for oauthlib's Server class.
  - `PKCE_REQUIRED` to require PKCE.
* Add `createapplication` management command to create an application.
* Add `id` in toolkit admin console applications list.
* Add nonstandard Google support for [urn:ietf:wg:oauth:2.0:oob] `redirect_uri`
  for [Google OAuth2](https://developers.google.com/identity/protocols/OAuth2InstalledApp) "manual copy/paste".
  **N.B.** this feature appears to be deprecated and replaced with methods described in
  [RFC 8252: OAuth2 for Native Apps](https://tools.ietf.org/html/rfc8252) and *may* be deprecated and/or removed
  from a future release of Django-oauth-toolkit.

### Changed
* Change this change log to use [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) format.
* **Backwards-incompatible** squashed migrations:
  If you are currently on a release < 1.2.0, you will need to first install 1.2.0 then `manage.py migrate` before
  upgrading to >= 1.3.0.
* Improved the [tutorial](https://django-oauth-toolkit.readthedocs.io/en/latest/tutorial/tutorial.html).

### Removed
* Remove support for Python 3.4
* Remove support for Django<=2.0
* Remove requirement for oauthlib<3.0

### Fixed
* Fix a race condition in creation of AccessToken with external oauth2 server.
* Fix several concurrency issues. (#[638](https://github.com/django-oauth/django-oauth-toolkit/issues/638))
* Fix to pass `request` to `django.contrib.auth.authenticate()` (#[636](https://github.com/django-oauth/django-oauth-toolkit/issues/636))
* Fix missing `oauth2_error` property exception oauthlib_core.verify_request method raises exceptions in authenticate.
  (#[633](https://github.com/django-oauth/django-oauth-toolkit/issues/633))
* Fix "django.db.utils.NotSupportedError: FOR UPDATE cannot be applied to the nullable side of an outer join" for postgresql.
  (#[714](https://github.com/django-oauth/django-oauth-toolkit/issues/714))
* Fix to return a new refresh token during grace period rather than the recently-revoked one.
  (#[702](https://github.com/django-oauth/django-oauth-toolkit/issues/702))
* Fix a bug in refresh token revocation.
  (#[625](https://github.com/django-oauth/django-oauth-toolkit/issues/625))

## 1.2.0 [2018-06-03]

* **Compatibility**: Python 3.4 is the new minimum required version.
* **Compatibility**: Django 2.0 is the new minimum required version.
* **New feature**: Added TokenMatchesOASRequirements Permissions.
* validators.URIValidator has been updated to match URLValidator behaviour more closely.
* Moved `redirect_uris` validation to the application clean() method.


## 1.1.2 [2018-05-12]

* Return state with Authorization Denied error (RFC6749 section 4.1.2.1)
* Fix a crash with malformed base64 authentication headers
* Fix a crash with malformed IPv6 redirect URIs

## 1.1.1 [2018-05-08]

* **Critical**: Django OAuth Toolkit 1.1.0 contained a migration that would revoke all existing
  RefreshTokens (`0006_auto_20171214_2232`). This release corrects the migration.
  If you have already ran it in production, please see the following issue for more details:
  https://github.com/django-oauth/django-oauth-toolkit/issues/589


## 1.1.0 [2018-04-13]

* **Notice**: The Django OAuth Toolkit project is now hosted by JazzBand.
* **Compatibility**: Django 1.11 is the new minimum required version. Django 1.10 is no longer supported.
* **Compatibility**: This will be the last release to support Django 1.11 and Python 2.7.
* **New feature**: Option for RFC 7662 external AS that uses HTTP Basic Auth.
* **New feature**: Individual applications may now override the `ALLOWED_REDIRECT_URI_SCHEMES`
  setting by returning a list of allowed redirect uri schemes in `Application.get_allowed_schemes()`.
* **New feature**: The new setting `ERROR_RESPONSE_WITH_SCOPES` can now be set to True to include required
  scopes when DRF authorization fails due to improper scopes.
* **New feature**: The new setting `REFRESH_TOKEN_GRACE_PERIOD_SECONDS` controls a grace period during which
  refresh tokens may be reused.
* An `app_authorized` signal is fired when a token is generated.

## 1.0.0 [2017-06-07]

* **New feature**: AccessToken, RefreshToken and Grant models are now swappable.
* #477: **New feature**: Add support for RFC 7662 (IntrospectTokenView, introspect scope)
* **Compatibility**: Django 1.10 is the new minimum required version
* **Compatibility**: Django 1.11 is now supported
* **Backwards-incompatible**: The `oauth2_provider.ext.rest_framework` module
  has been moved to `oauth2_provider.contrib.rest_framework`
* #177: Changed `id` field on Application, AccessToken, RefreshToken and Grant to BigAutoField (bigint/bigserial)
* #321: Added `created` and `updated` auto fields to Application, AccessToken, RefreshToken and Grant
* #476: Disallow empty redirect URIs
* Fixed bad `url` parameter in some error responses.
* Django 2.0 compatibility fixes.
* The dependency on django-braces has been dropped.
* The oauthlib dependency is no longer pinned.

## 0.12.0 [2017-02-24]

* **New feature**: Class-based scopes backends. Listing scopes, available scopes and default scopes
  is now done through the class that the `SCOPES_BACKEND_CLASS` setting points to.
  By default, this is set to `oauth2_provider.scopes.SettingsScopes` which implements the
  legacy settings-based scope behaviour. No changes are necessary.
* **Dropped support for Python 3.2 and Python 3.3**, added support for Python 3.6
* Support for the `scopes` query parameter, deprecated in 0.6.1, has been dropped
* #448: Added support for customizing applications' allowed grant types
* #141: The `is_usable(request)` method on the Application model can be overridden to dynamically
  enable or disable applications.
* #434: Relax URL patterns to allow for UUID primary keys


## 0.11.0 [2016-12-1]

* #315: AuthorizationView does not overwrite requests on get
* #425: Added support for Django 1.10
* #396: added an IsAuthenticatedOrTokenHasScope Permission
* #357: Support multiple-user clients by allowing User to be NULL for Applications
* #389: Reuse refresh tokens if enabled.


## 0.10.0 [2015-12-14]

* **#322: dropping support for python 2.6 and django 1.4, 1.5, 1.6**
* #310: Fixed error that could occur sometimes when checking validity of incomplete AccessToken/Grant
* #333: Added possibility to specify the default list of scopes returned when scope parameter is missing
* #325: Added management views of issued tokens
* #249: Added a command to clean expired tokens
* #323: Application registration view uses custom application model in form class
* #299: `server_class` is now pluggable through Django settings
* #309: Add the py35-django19 env to travis
* #308: Use compact syntax for tox envs
* #306: Django 1.9 compatibility
* #288: Put additional information when generating token responses
* #297: Fixed doc about SessionAuthenticationMiddleware
* #273: Generic read write scope by resource


## 0.9.0 [2015-07-28]

* ``oauthlib_backend_class`` is now pluggable through Django settings
* #127: ``application/json`` Content-Type is now supported using ``JSONOAuthLibCore``
* #238: Fixed redirect uri handling in case of error
* #229: Invalidate access tokens when getting a new refresh token
* added support for oauthlib 1.0


## 0.8.2 [2015-06-25]

* Fix the migrations to be two-step and allow upgrade from 0.7.2

## 0.8.1 [2015-04-27]

* South migrations fixed. Added new django migrations.

## 0.8.0 [2015-03-27]

* Several docs improvements and minor fixes
* #185: fixed vulnerabilities on Basic authentication
* #173: ProtectResourceMixin now allows OPTIONS requests
* Fixed `client_id` and `client_secret` characters set
* #169: hide sensitive information in error emails
* #161: extend search to all token types when revoking a token
* #160: return empty response on successful token revocation
* #157: skip authorization form with ``skip_authorization_completely`` class field
* #155: allow custom uri schemes
* fixed ``get_application_model`` on Django 1.7
* fixed non rotating refresh tokens
* #137: fixed base template
* customized ``client_secret`` length
* #38: create access tokens not bound to a user instance for *client credentials* flow


## 0.7.2 [2014-07-02]

* Don't pin oauthlib

## 0.7.1 [2014-04-27]

* Added database indexes to the OAuth2 related models to improve performances.

**Warning: schema migration does not work for sqlite3 database, migration should be performed manually**

## 0.7.0 [2014-03-01]

* Created a setting for the default value for approval prompt.
* Improved docs
* Don't pin django-braces and six versions

**Backwards incompatible changes in 0.7.0**

* Make Application model truly "swappable" (introduces a new non-namespaced setting `OAUTH2_PROVIDER_APPLICATION_MODEL`)


## 0.6.1 [2014-02-05]

* added support for `scope` query parameter keeping backwards compatibility for the original `scopes` parameter.
* __str__ method in Application model returns content of `name` field when available

## 0.6.0 [2014-01-26]

* oauthlib 0.6.1 support
* Django dev branch support
* Python 2.6 support
* Skip authorization form via `approval_prompt` parameter

**Bugfixes**

* Several fixes to the docs
* Issue #71: Fix migrations
* Issue #65: Use OAuth2 password grant with multiple devices
* Issue #84: Add information about login template to tutorial.
* Issue #64: Fix urlencode clientid secret


## 0.5.0 [2013-09-17]

* oauthlib 0.6.0 support

**Backwards incompatible changes in 0.5.0**

* `backends.py` module has been renamed to `oauth2_backends.py` so you should change your imports whether
  you're extending this module

**Bugfixes**

* Issue #54: Auth backend proposal to address #50
* Issue #61: Fix contributing page
* Issue #55: Add support for authenticating confidential client with request body params
* Issue #53: Quote characters in the url query that are safe for Django but not for oauthlib


## 0.4.1 [2013-09-06]

* Optimize queries on access token validation

## 0.4.0 [2013-08-09]

**New Features**

* Add Application management views, you no more need the admin to register, update and delete your application.
* Add support to configurable application model
* Add support for function based views

**Backwards incompatible changes in 0.4.0**

* `SCOPE` attribute in settings is now a dictionary to store `{'scope_name': 'scope_description'}`
* Namespace `oauth2_provider` is mandatory in urls. See issue #36

**Bugfixes**

* Issue #25: Bug in the Basic Auth parsing in Oauth2RequestValidator
* Issue #24: Avoid generation of `client_id` with ":" colon char when using HTTP Basic Auth
* Issue #21: IndexError when trying to authorize an application
* Issue #9: `default_redirect_uri` is mandatory when `grant_type` is implicit, `authorization_code` or all-in-one
* Issue #22: Scopes need a verbose description
* Issue #33: Add django-oauth-toolkit version on example main page
* Issue #36: Add mandatory namespace to urls
* Issue #31: Add docstring to OAuthToolkitError and FatalClientError
* Issue #32: Add docstring to `validate_uris`
* Issue #34: Documentation tutorial part1 needs corsheaders explanation
* Issue #36: Add mandatory namespace to urls
* Issue #45: Add docs for AbstractApplication
* Issue #47: Add docs for views decorators


## 0.3.2 [2013-07-10]

* Bugfix #37: Error in migrations with custom user on Django 1.5

## 0.3.1 [2013-07-10]

* Bugfix #27: OAuthlib refresh token refactoring

## 0.3.0 [2013-06-14]

* [Django REST Framework](http://django-rest-framework.org/) integration layer
* Bugfix #13: Populate request with client and user in `validate_bearer_token`
* Bugfix #12: Fix paths in documentation

**Backwards incompatible changes in 0.3.0**

* `requested_scopes` parameter in ScopedResourceMixin changed to `required_scopes`


## 0.2.1 [2013-06-06]

* Core optimizations

## 0.2.0 [2013-06-05]

* Add support for Django1.4 and Django1.6
* Add support for Python 3.3
* Add a default ReadWriteScoped view
* Add tutorial to docs


## 0.1.0 [2013-05-31]

* Support OAuth2 Authorization Flows


## 0.0.0 [2013-05-17]

* Discussion with Daniel Greenfeld at Django Circus
* Ignition
