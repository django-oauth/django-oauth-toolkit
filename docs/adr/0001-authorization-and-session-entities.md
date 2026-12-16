# ADR 0001: Authorization lineage and session identity in the token model

- **Status:** Draft — for discussion (revision 3, see *Revision log*)
- **Deciders:** django-oauth-toolkit maintainers
- **Date:** 2026-07-05; revised 2026-10-02 and 2026-12-16
- **Related:** #1723 (discussion), #1545 and #1573 (OIDC Back-Channel
  Logout), #1903 and #1926 (code-reuse revocation), #1916 (consent and
  `resource`), #1604, #1402

> Revisions 1 and 2 of this ADR were titled *Authorization and Session
> entities in the token model* and proposed two new swappable models.
> Revision 3 keeps their analysis and their semantics, and replaces the two
> models with identifiers carried on the existing rows. The file name is
> unchanged so that links keep working.

## Motivation

DOT is increasingly deployed as an identity provider, and a cluster of
long-standing problems blocks it from doing that job correctly. Each has
been reported or worked around individually; this ADR argues they share a
root cause and should be fixed structurally rather than symptom by symptom.

**Logout is wrong, and session-scoped logout is impossible.**

- RP-initiated logout cannot scope revocation to the session being ended:
  logging out of one website in one browser deletes the user's tokens for
  *every* application on *every* device, while the user's login in other
  browsers survives untouched.
- OIDC Back-Channel Logout (#1545) can only be offered in its `sub`-only
  form, which asks each relying party to end *all* of the user's sessions.
  The session-scoped form needs a `sid` claim, and DOT has no session
  identifier to put in one.

**Security-relevant spec gaps.**

- RFC 6749 §4.1.2 and RFC 9700 (OAuth Security BCP) call for revoking all
  tokens issued on a replayed authorization code. DOT deletes the code at
  exchange, so a replayed code is indistinguishable from a random one and
  the tokens it minted cannot be found.
- Refresh-token reuse detection leans on `token_family`, a bookkeeping
  field that records lineage for one flow only.
- The `auth_time` claim is asserted from `user.last_login`, which is
  user-global: logging in on a phone silently refreshes the authentication
  time claimed to RPs in a laptop's session.

**Consent is not a first-class fact.**

- Whether a user has authorized an application is inferred from whether an
  unexpired access token happens to exist. Consent is forgotten when tokens
  expire and remembered only as long as tokens live.
- There is no way to show a user which applications they have authorized,
  revoke one application's access as a unit, or audit which tokens resulted
  from which act of consent.

**Root cause.** The token tables are the only durable state, and their
rows do not say where they came from. Two facts are missing from every
row: *which authorization event produced it* and *which login session that
event happened in*. Revision 3 records those two facts. It does not yet
record consent, which is a third fact with a different key (see *What this
revision gives up*).

## Summary

Record two identifiers, and one timestamp, on the rows DOT already writes.
Add no models.

1. **`token_family`** identifies one authorization event and everything
   descended from it: the code or device code, and every access token,
   refresh token and ID Token issued on it, through every rotation. The
   column exists on `RefreshToken` today; it is extended to the other rows
   and minted when the user authorizes, not when the first refresh token is
   written.
2. **`sid`** identifies the OP session: one user, logged in, in one user
   agent. It is minted in the Django session, issued as the `sid` claim,
   and stamped on every row that an interactive authorization produces.
3. **`authenticated_at`** is the time of the login that the authorization
   relied on, snapshotted at the authorization event, and is the source of
   the `auth_time` claim.

These are the same two axes revision 2 modelled as `Authorization` and
`Session`. They stay orthogonal: revoking a family is not ending a session,
and ending a session is not revoking consent. What changes is the
representation. A table is added later, when a feature needs a fact that
no token row can hold (see *When a table is added*).

## Context

### What DOT records today

Re-verified against master on 2026-12-16.

- **`Grant` models the authorization code and nothing durable.** The row
  is created in `_create_authorization_code()` (authorization code and
  hybrid flows) and **deleted** at token exchange by
  `invalidate_authorization_code()`. Nothing can reference it after the
  roughly 60 seconds it lives.
- **`DeviceGrant` is a second flow-specific credential table** (the
  `device_code`), not unified with `Grant`.
- **Lineage exists for one flow.** `RefreshToken.token_family` is minted in
  `_create_refresh_token()` when a chain's first refresh token is written
  and copied forward on rotation; `RefreshToken.revoke_family()` revokes a
  chain in a constant number of queries. Access tokens and ID Tokens do not
  carry it, so tokens issued without a refresh token (implicit, the
  front-channel tokens of hybrid, client credentials) have no lineage, and
  an ID Token is unreachable once the access token it was issued with has
  been rotated out (#1604).
- **Consent memory is an access-token scan.** `AuthorizationView` with
  `require_approval="auto"` skips the consent screen iff an *unexpired
  access token* for user × application covers the requested scopes and
  claims. Under `auto` the scan ignores the RFC 8707 `resource` list
  (#1916).
- **The login is recorded, but only in the Django session.** Since #1013,
  `oauth2_provider/authorization_server/sessions.py` stores the time and a
  per-login identifier in the Django session at `user_logged_in`, and
  `max_age` and `prompt=login` are enforced against them. Nothing copies
  them onto a `Grant` or a token, so:
  - the ID Token's `auth_time` is still read from `user.last_login`
    (`OAuth2Validator.get_id_token_dictionary`). The OP therefore enforces
    `max_age` against one clock and asserts `auth_time` from another;
  - there is no `sid` claim, and nothing on a token row says which login
    session it belongs to, so `do_logout()` deletes **all** of the user's
    tokens across all applications and devices, while Django sessions in
    *other* browsers survive. Over-broad and under-broad at once.

### What the specs say

- **RFC 6749 does not define a session.** It defines grants and tokens,
  and leaves how the authorization server authenticates the resource owner
  out of scope (§3.1). "Session" appears only in passing, as one way an
  authorization server might recognise a returning user.
- **OpenID Connect defines a Session relative to a relying party.** Session
  Management 1.0 §1.2 (the Front-Channel and Back-Channel Logout specs use
  the same term): "Continuous period of time during which an End-User
  accesses a Relying Party relying on the Authentication of the End-User
  performed by the OpenID Provider." Revisions 1 and 2 paraphrased this as
  a period of authentication *at the OP*; that is the OP's own login state,
  which the specs rely on but do not name.
- **The `sid` claim bridges the two.** Back-Channel Logout 1.0 §2.1: "This
  represents a Session of a User Agent or device for a logged-in End-User
  at an RP. Different `sid` values are used to identify distinct sessions
  at an OP. The `sid` value need only be unique in the context of a
  particular issuer. Its contents are opaque to the RP." The spec does not
  say whether an OP issues one `sid` to every RP in a login session or a
  different one to each.
- **A Logout Token needs `sub` or `sid`, not both** (Back-Channel Logout
  1.0 §2.4): "If a `sid` Claim is not present, the intent is that all
  sessions at the RP for the End-User identified by the `iss` and `sub`
  Claims be logged out."
- **Logout and refresh tokens** (Back-Channel Logout 1.0 §2.7): "Refresh
  tokens issued without the `offline_access` property to a session being
  logged out SHOULD be revoked. Refresh tokens issued with the
  `offline_access` property normally SHOULD NOT be revoked."
- **`auth_time` on refresh** (OpenID Connect Core 1.0 §12.2): an ID Token
  issued on refresh that contains `auth_time` "MUST represent the time of
  the original authentication - not the time that the new ID token is
  issued".
- **Code reuse** (RFC 6749 §4.1.2): the server MUST deny a reused code and
  SHOULD revoke all tokens previously issued on it.
- **No OAuth RFC defines a durable consent record.** It is deliberately out
  of scope, and mature implementations each invented one: Keycloak
  `UserConsent`, Ory Hydra consent sessions, Okta's Grants API.

## Decision

### The values

| Value | Meaning | Minted | Lives on |
|---|---|---|---|
| `token_family` (UUID) | One authorization event and everything issued on it | At the authorization event | `Grant`, `DeviceGrant`, `AccessToken`, `RefreshToken` (exists), `IDToken` |
| `sid` (UUID) | The OP session the event happened in; NULL when there was none | Lazily, in the Django session | The same five |
| `authenticated_at` (datetime) | The login the event relied on; NULL when there was none | Copied from the session at the event | `Grant`, `DeviceGrant`; `RefreshToken` once ID Tokens are issued on refresh (#1402) |

All columns are nullable. None is a foreign key. `token_family` and `sid`
are indexed on the three token tables, because revocation and logout
select rows by them.

The name `token_family` is kept. It is already a column, an index and a
public classmethod (`revoke_family()`), and "everything descended from one
authorization event" is what a family is. If a table is ever keyed on it,
the table's rows take the family UUID as their identifier.

### Where each value comes from

| Flow | `token_family` | `sid` and `authenticated_at` |
|---|---|---|
| Authorization code | minted when the `Grant` is created, handed to the tokens at exchange | read from the session at the authorization endpoint, stored on the `Grant`, handed to the tokens at exchange |
| Hybrid | as authorization code; the tokens issued in the authorization response share the `Grant`'s family | as authorization code |
| Implicit | minted at approval, written on the tokens directly | read from the session at approval |
| Device (RFC 8628) | minted when the `DeviceGrant` is created | read from the verification-page session when the user approves |
| ROPC | minted at token issuance | NULL |
| Client credentials | minted per token (a family of one) | NULL |
| Refresh | **inherited** from the refresh token presented | inherited |
| RS introspection cache rows | NULL | NULL |

The values travel the way `acr` and `claims` already do: read at the
authorization endpoint, stored on the `Grant`, restored onto the oauthlib
request in `validate_code()`, and written when the tokens are saved. On
refresh they are copied from the old refresh token to the new rows, as
`user`, `application`, `resource` and `token_family` already are.

### Invariants

1. Every token this authorization server issues carries a `token_family`.
   NULL means a row written before this ADR was implemented, or a row the
   resource-server introspection cache wrote.
2. A family never spans users or clients.
3. `sid` and `authenticated_at` are fixed at the authorization event. They
   never change within a family, including across refresh.
4. The values select rows; they authorize nothing. No request is allowed
   because a column matches. They decide which rows a revocation or a
   logout touches and which claims an ID Token carries.
5. NULL means "this axis does not apply", permanently, not "not yet
   backfilled". Nothing is backfilled.

### The OP session, and how it relates to the Django session

**The Django session carries the OP session. It is not the OP session.**

For interactive flows in a stock deployment the two coincide: the
authorization endpoint requires `request.user`, and Django's session is
what makes `request.user` true. But they are not the same thing, and the
design must not make them the same thing:

- A Django session can exist before anyone logs in (an anonymous session
  keeps its data through `login()`), and its key changes at login. The OP
  session is the *authenticated span* inside it.
- A deployment can authenticate the authorization endpoint without a
  Django session at all (per-request authentication), and then there is no
  OP session for DOT to identify.
- Behind Shibboleth, CAS or SAML, the Django session is a local projection
  of a session that lives upstream and may end earlier or later.
- Cache-backed and signed-cookie session stores cannot be enumerated, so
  nothing may depend on finding a Django session by key.

The decision that follows:

- **`sid` is a value stored in the Django session's data**, not the session
  key. The key is the authentication cookie's value and must never appear
  in a token.
- **It is minted lazily and once.** The first authenticated authorization
  request in a Django session that has no `sid` mints a UUID and stores
  it. Later requests reuse it. Django discards session data on `logout()`
  and when a different user logs in, so the `sid` ends exactly when the
  authenticated span does. When the same user re-authenticates
  (`prompt=login`, `max_age`), Django keeps the session data, so the `sid`
  is kept: RPs that hold it must stay reachable by session-scoped logout.
- **It is not the per-login identifier in `sessions.py`.** That value
  changes on every login, by design, so that a re-authentication can be
  told from the login before it. `sid` must survive re-authentication.
- **`authenticated_at` is sourced, in order**, from the login time
  `sessions.py` records at `user_logged_in`; from an overridable hook, for
  deployments whose authoritative login is upstream; and from
  `user.last_login` only for sessions that predate this feature or were
  created without `login()`. The last is today's behaviour and is
  documented as degraded.
- **Both are read through one overridable hook**, following the precedent
  of `OAuth2Validator.get_acr()`, so a deployment with upstream or
  session-less authentication can supply its own `sid` and authentication
  time, or return none.
- **Django stays the only authority on whether the user is logged in.**
  DOT keeps no copy of the session's expiry or state, so there is no second
  source of truth to drift.

### Scope of a session

A session is per user and user agent, **across applications**. It is not
per application.

- Logout is the operation that defines the boundary. "Log me out" at the
  OP ends the login in that browser, and Back-Channel Logout exists to tell
  *every* RP that relied on that login. A per-application session could not
  express that.
- A per-application session already has a name in this design: it is a
  `token_family`, or the set of families one client holds under one `sid`.
- One `sid` value is issued to every RP in the OP session. The spec allows
  a distinct value per RP, which would stop RPs correlating a user's
  session between themselves. That can be added later without a schema
  change, by deriving the issued value from the stored `sid` and the
  `client_id` (see *Open questions*).

"Which RPs took part in this session" is derived: the distinct
applications over the ID Token rows stamped with the `sid`.

### What the values make possible

- **Code-reuse revocation** (#1903). The `Grant` is marked as used instead
  of being deleted and is kept until it expires. A second presentation is
  then recognisable, and `revoke_family()` revokes what the first one
  issued. #1926 implements this for the authorization code flow; this ADR
  adds the family to `AccessToken` and `IDToken` so that the front-channel
  tokens of a hybrid response are covered too.
- **Reuse detection for every flow.** A rotation family is no longer
  special to flows that start with a refresh token.
- **A correct `auth_time`**, from the `Grant`'s `authenticated_at`, and,
  once ID Tokens are issued on refresh (#1402), from the refresh token's
  copy, which satisfies OpenID Connect Core §12.2.
- **The `sid` claim** in ID Tokens, and `backchannel_logout_session_supported`
  in discovery. A `sub`-only Back-Channel Logout (#1573) needs none of
  this and can ship first; adding `sid` to its Logout Tokens is additive.
- **Session-scoped logout**, defined below.
- **Reachable ID Tokens** (#1604). An ID Token row can be found, and
  reaped, by family after its access token is gone.

### Logout and revocation semantics

Carried over from revision 2, because this is the pair most at risk of
being conflated:

- **Revoking a family** kills that token chain on every device. It does
  not log anyone out, and it is not a withdrawal of consent.
- **Terminating a session** ends one login in one user agent. It does not
  touch the user's other browsers or their offline grants.

Terminating a session is an *operation*, not a state. Given a `sid`, it:

1. deletes unexchanged `Grant`s and closes approved-but-unredeemed
   `DeviceGrant`s stamped with it, so that a code issued a moment before
   logout cannot mint tokens after it;
2. revokes every family stamped with it, **except** families whose granted
   scope includes `offline_access` (Back-Channel Logout 1.0 §2.7);
3. sends a Logout Token, carrying `sid` and `sub`, to each participating RP
   that registered a `backchannel_logout_uri`;
4. removes the ID Token rows stamped with it.

Because step 4 removes what step 3 reads, running the operation twice
notifies no one twice. It is triggered by RP-initiated logout (the `sid`
comes from the validated `id_token_hint`, or from the current Django
session) and by Django's `user_logged_out` signal, which fires while the
session data can still be read.

RP-initiated logout moves to this operation **behind a setting**. Today's
revoke-everything behaviour stays the default until a deprecation cycle
completes. Rows with a NULL `sid` are covered by the `sub`-only behaviour
that exists today.

### Consent

Unchanged from revision 2, and independent of everything above:

- **The coverage rule.** A prior authorization covers a request iff the
  requested scopes are a subset of the granted scopes, and the requested
  resources are a subset of the granted resources, where an empty resource
  list is a distinct value ("unrestricted audience") and not a wildcard.
  A request carrying RFC 9396 `authorization_details` is never
  auto-covered.
- **`require_approval="auto"` keeps scanning access tokens**, with the
  coverage rule applied to it (#1916). That is a bug fix that needs no
  schema.
- **Remembered consent gets its own record and its own ADR.** Its key is
  user × client, not one authorization event. Nothing in this revision
  constrains its design, because this revision adds no table that would
  have to be compatible with it.

### When a table is added

A table is added when a feature needs a fact that must exist while no
token row does, or a state that belongs to the family or session as a
whole. Three such features are known:

| Feature | Fact that needs a row | Natural key |
|---|---|---|
| Remembered consent, an "authorized applications" page, revoke-by-application | what the user has agreed to, and whether they withdrew it | user × `client_id` |
| Revoking self-contained access tokens (RFC 9068) | "this family is revoked", outliving the token rows | `token_family` |
| Back-Channel Logout delivery with retries | per-RP delivery state for one logout | `sid` × `client_id` |

Rules for any such table, decided now so they are not re-argued per
feature:

- **It is a concrete model, not a swappable one.** The five swappable
  models already force a `makemigrations` cycle on every project that
  swaps one, and the circular references between them are the standing
  problem in #871. A deployment extends a concrete table through documented
  hooks or its own one-to-one model.
- **Token rows reference it by value** (`token_family`, `sid`), **not by
  foreign key.** The token models can be routed to a different database
  from the rest (`router.db_for_write()` is consulted throughout), where a
  foreign key cannot be enforced, and a foreign key from a swappable base
  to a new model is what creates the migration ordering problem.
- **Its schema lands with the feature that reads it**, not ahead of it.

The columns added here stay when a table arrives. Nothing is migrated
twice.

### Resource-server deployments

A deployment that only validates tokens, by introspection against another
authorization server, gains nullable columns on the token table it already
writes to and nothing else. It defines no new model and no new setting.
The columns are always NULL on the rows its cache writes and never acquire
a meaning there.

## What this revision gives up

Compared with revision 2, and stated plainly:

- **No durable consent.** Consent is still remembered only while a token
  lives. This was already deferred in revision 2; it is now deferred
  without a per-event row to build it from.
- **No history.** When `cleartokens` reaps the rows of a family, the fact
  that the authorization happened is gone. There is no audit trail.
- **No absolute lifetime for a chain.** Refresh lifetime stays a sliding
  window. An absolute cap needs one more copied-forward timestamp on
  `RefreshToken` and is left to the change that introduces it.
- **No record that a session ended, or why.** Termination is an event; it
  leaves no row behind.
- **A session that expires without a logout is not observed.** Django
  sends no signal when a session lapses, so its tokens live out their own
  lifetimes and no Logout Token is sent. Revision 2 had the same gap in
  practice: its `Session.expires` had no specified way to track Django's
  sliding expiry.
- **More columns.** Twelve nullable columns across five models once every
  step has landed, where revision 2 added five foreign keys and two tables.
  The values are denormalised: each is copied forward on rotation.
- **The client-principal question is untouched.** Tokens keep their
  `application` foreign key. See *Related decisions*.

## Alternatives considered

- **`Authorization` and `Session` as swappable models (revisions 1 and
  2).** Deferred, not rejected. The analysis stands and the semantics above
  are taken from it. Four things changed the cost-benefit:
  1. Revision 2 itself established that `Authorization` is a lineage
     record and not the consent ledger, and moved consent to a later table
     with a different key. What remained for `Authorization` to do in its
     first three phases is carried by values the rotation code already
     knows how to copy.
  2. Two more swappable models, with foreign keys from all five existing
     ones, is the most expensive shape available for downstream projects,
     and it is what forced the "land all schema in one wave, inert" rule.
  3. One external review changed the consent model, the coverage rule and
     the source of `auth_time`. A schema that moves that much under one
     review should not be frozen a release ahead of the code that uses it.
  4. A `Session` row duplicates state Django owns, with no specified way to
     keep the copy true.
- **One lean, concrete lineage table keyed by `token_family`**, holding
  `sid`, `authenticated_at` and `created`, with a single reference column
  on each token table. This needs four new columns instead of twelve and
  keeps each fact in one place. Not chosen now because it adds a write to
  every authorization event and a lookup to every code exchange and
  refresh, it needs a cross-database read where tokens are routed
  elsewhere, and no feature in the first three steps reads anything the
  token row cannot carry. It is the shape the RFC 9068 row in *When a
  table is added* would take.
- **The refresh token, or `token_family`, as the session.** Rejected, as
  in revision 1. Flows without refresh tokens still have sessions;
  `offline_access` chains must outlive the session by definition; one
  session spans many chains across RPs.
- **A session per application.** Rejected; see *Scope of a session*.
- **The Django session key as the `sid`.** Rejected: it is the
  authentication cookie's value, it changes at login, and not every session
  store can be searched by it.
- **The per-login identifier in `sessions.py` as the `sid`.** Rejected: it
  changes at every login, and `sid` must survive re-authentication.
- **OIDC Session Management 1.0 (`check_session_iframe`).** Out of scope:
  it depends on third-party cookies that browsers block.

## Consequences

### Positive

- Code-reuse revocation covers every flow that has a code.
- `auth_time` is correct per session, and stays correct on refresh.
- ID Tokens carry `sid`; Back-Channel Logout can be session-scoped; a
  front-channel implementation would have what it needs.
- RP-initiated logout can be scoped to one session.
- No new model, setting or admin surface, and no new requirement on
  resource-server-only deployments.
- Each step is additive and behaviour-preserving until a setting is
  turned on, so none of it has to wait for a major release.
- #1926 is the first step of this design, not an interim one.

### Negative and risks

- Projects with swapped token models run `makemigrations` once per step
  that adds a column to a model they swap, where revision 2 aimed for one
  wave.
- Copy-forward is a discipline. A new grant type or a custom
  `save_bearer_token()` that forgets to carry the values produces rows with
  no lineage. Tests must assert invariant 1 for every flow.
- `Grant` rows persist until they expire instead of being deleted at
  exchange. Deployments that override `invalidate_authorization_code()`
  keep working but lose reuse detection, as revision 2 noted.
- Session-scoped logout revokes every chain without `offline_access`,
  including those of clients that are not OpenID Connect clients and never
  ask for that scope. That is what the spec says and it is narrower than
  today's default, but it needs to be documented where the setting is.
- The quality of `authenticated_at` depends on the login path, as in
  revision 2.

## Implementation sequencing

Each step ships its own columns with the code that reads them.

- **Step 0 — `sub`-only Back-Channel Logout (#1573).** Needs nothing from
  this ADR.
- **Step 1 — lineage.** `token_family` on `Grant`, `DeviceGrant`,
  `AccessToken` and `IDToken`; the `Grant` kept until expiry; revocation on
  code reuse (#1903, #1926); `revoke_family()` extended to the family's ID
  Tokens and to access tokens that have no refresh token.
- **Step 1b — coverage rule (#1916).** Independent of every other step.
- **Step 2 — session identity.** `sid` on the five models and
  `authenticated_at` on `Grant` and `DeviceGrant`; the hook that supplies
  them; `auth_time` from the snapshot; the `sid` claim; `sid` in Logout
  Tokens and `backchannel_logout_session_supported: true`; the
  terminate-session operation; session-scoped RP-initiated logout behind a
  setting.
- **Step 3 — ID Tokens on refresh (#1402).** `authenticated_at` on
  `RefreshToken`.
- **Separate ADRs.** Remembered consent; and the decisions listed next.

## Related decisions, deliberately not made here

The companion document *0001-entity-model-revision.md* attached several
further questions to this ADR as gates on its schema. With no new table
here, none of them is a gate any more. They are recorded so they are not
lost:

- **Client principal versus client registration** (the CIMD row problem).
  Its own ADR. This revision adds nothing that references `Application`,
  so it forecloses nothing.
- **The resource-server introspection cache sharing `AccessToken`.** Its
  own ADR, best taken together with RFC 9068, since both need a token
  object that is not a row. The one constraint from here is invariant 1.
- **A `cnf` binding slot** for DPoP and mutual TLS, and **an
  `authorization_details` column** for RFC 9396. Added with those
  features. Nothing is reserved in advance.
- **Two defects the companion found are not design questions** and should
  be fixed on their own: `client_id` is 255 characters wide on
  `Application` and 100 on `DeviceGrant` and the stored authorization
  request, so a CIMD client with a long URL can fail where pushed
  authorization requests are required; and the introspection endpoint's
  token lookup, which is to be handled through the security process.

## Open questions

1. **Device flow and logout.** The approving browser's `sid` is recorded on
   the device's tokens. Should ending that browser session revoke them?
   The device is a different user agent, and its tokens are usually meant
   to outlive the browser. Proposed: record the `sid`, and exclude
   device-flow families from step 2 of termination unless a setting says
   otherwise.
2. **A different user logging in in the same browser.** Django flushes the
   session without sending `user_logged_out`, so the previous user's `sid`
   is never terminated. Should the `user_logged_in` receiver terminate it?
   (Revision 2, question 8.)
3. **A logout request whose `id_token_hint` names another session.** When
   the hint's `sid` differs from the current Django session's, which one is
   terminated: the hint's, the browser's, or both?
4. **One `sid` for all RPs, or one per RP.** Proposed: one value now; a
   per-RP value derived from it later if correlation between RPs becomes a
   concern.
5. **`offline_access` and plain OAuth clients.** Should session-scoped
   logout spare chains of clients that are not OpenID Connect clients, or
   follow the scope strictly?
6. **Hook shape.** One method returning `(sid, authenticated_at)`, or two.
   (Revision 2, question 7.)
7. **Concrete, not swappable, for future tables.** Stated above as a rule.
   It reverses the convention every existing model follows and should be
   confirmed explicitly.
8. **When session-scoped logout becomes the default.**
9. **Resource coverage for resource-less grants.** Whether a deployment
   may opt into "a resource-less grant covers any resource". (Revision 2,
   question 6.)

## Revision log

**Revision 3 (2026-12-16)** — identifiers first.

- **Representation changed; semantics kept.** The `Authorization` and
  `Session` models are replaced by `token_family`, `sid` and
  `authenticated_at` on existing rows. The coverage rule, the distinction
  between revoking and terminating, the sources of `authenticated_at` and
  the deferral of the consent record are carried over from revision 2
  unchanged. The reasons are under *Alternatives considered*.
- **The relationship between the Django session and the OP session is
  stated**, and the session's scope (per user agent, across applications)
  is argued, not assumed.
- **Three statements in earlier revisions were corrected against the
  specs and the code.** Back-Channel Logout does not require `sid`; a
  Logout Token may carry `sub` alone, so #1573 does not depend on this
  ADR. The OpenID Connect definition of a Session is relative to a relying
  party, not to the OP. And since #1013 the login time is recorded per
  session and enforced for `max_age`; what remains wrong is that the
  `auth_time` claim is still read from `user.last_login`.
- **The companion document's schema gates are released.** See *Related
  decisions, deliberately not made here*.
- **Phases renumbered as steps**, each landing its own columns.

**Revision 2 (2026-10-02)** — incorporated the external design review
posted on #1723: `resource` added to what an authorization records and a
coverage rule defined over it; the source of the authentication time
specified, with a per-authorization snapshot so refreshed ID Tokens satisfy
OpenID Connect Core §12.2; remembered consent separated from the lifecycle
of one token chain and deferred; the deletion argument in the companion
document corrected; the lifetime rationale updated for refresh-token expiry
being enforced at validation. The full text of revision 2 is in this
file's history.
