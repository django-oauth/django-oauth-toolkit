import json
from functools import partial
from typing import Any
from urllib.parse import urlparse

from django.contrib.auth import logout
from django.contrib.auth.models import AnonymousUser
from django.db import router, transaction
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from django.views.generic import FormView, View
from jwcrypto import jwt
from jwcrypto.common import JWException
from jwcrypto.jwt import JWTExpired
from oauthlib.common import add_params_to_uri

from oauth2_provider.authorization_server import client_assertions
from oauth2_provider.authorization_server.forms import ConfirmLogoutForm
from oauth2_provider.authorization_server.oidc import request_objects
from oauth2_provider.authorization_server.oidc.handlers import (
    DISPATCHED_ATTR,
    collect_backchannel_logout_targets,
    send_backchannel_logout_requests,
)
from oauth2_provider.authorization_server.oidc.mixins import OIDCLogoutOnlyMixin, OIDCOnlyMixin
from oauth2_provider.authorization_server.oidc.server import userinfo_signing_available
from oauth2_provider.authorization_server.views.metadata import (
    ServerMetadataViewMixin,
    bcp_filter_code_challenge_methods,
    bcp_filter_grant_types,
    bcp_filter_response_types,
)
from oauth2_provider.authorization_server.views.mixins import AuthorizationServerViewMixin
from oauth2_provider.core.compat import login_not_required
from oauth2_provider.core.exceptions import (
    ClientIdMissmatch,
    InvalidIDTokenError,
    InvalidOIDCClientError,
    InvalidOIDCRedirectURIError,
    LogoutDenied,
    OIDCError,
)
from oauth2_provider.core.http import OAuth2ResponseRedirect
from oauth2_provider.core.utils import jwk_from_pem
from oauth2_provider.models import (
    AbstractGrant,
    AbstractIDToken,
    get_access_token_model,
    get_application_model,
    get_id_token_model,
    get_refresh_token_model,
)
from oauth2_provider.oauth2_validators import _get_key_for_unverified_token
from oauth2_provider.settings import oauth2_settings


Application = get_application_model()


@method_decorator(login_not_required, name="dispatch")
class ConnectDiscoveryInfoView(ServerMetadataViewMixin, OIDCOnlyMixin, View):
    """
    View used to show oidc provider configuration information per
    `OpenID Provider Metadata <https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata>`_
    """

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        issuer_url = oauth2_settings.oidc_issuer(request)
        userinfo_endpoint = oauth2_settings.OIDC_USERINFO_ENDPOINT or self._get_endpoint_url(
            request, "user-info", required=True
        )

        signing_algorithms = [Application.HS256_ALGORITHM]
        if oauth2_settings.OIDC_RSA_PRIVATE_KEY:
            signing_algorithms = [Application.RS256_ALGORITHM, Application.HS256_ALGORITHM]

        validator_class = oauth2_settings.OAUTH2_VALIDATOR_CLASS
        validator = validator_class()
        oidc_claims = list(set(validator.get_discovery_claims(request)))
        scopes_class = oauth2_settings.SCOPES_BACKEND_CLASS
        scopes = scopes_class()
        scopes_supported = [scope for scope in scopes.get_available_scopes()]

        response_types = bcp_filter_response_types(oauth2_settings.OIDC_RESPONSE_TYPES_SUPPORTED)

        data = {
            "issuer": issuer_url,
            "authorization_endpoint": self._get_endpoint_url(request, "authorize", required=True),
            "token_endpoint": self._get_endpoint_url(request, "token", required=True),
            "userinfo_endpoint": userinfo_endpoint,
            "jwks_uri": self._get_endpoint_url(request, "jwks-info", required=True),
            "scopes_supported": scopes_supported,
            # RFC 9700: mirror the RFC 8414 metadata gating so both discovery documents
            # agree with what the server actually accepts.
            "response_types_supported": response_types,
            # OpenID Connect Discovery 1.0 section 3 defaults this to
            # ["authorization_code", "implicit"] when omitted, which hides refresh_token.
            "grant_types_supported": bcp_filter_grant_types(
                oauth2_settings.OAUTH2_GRANT_TYPES_SUPPORTED, response_types
            ),
            "subject_types_supported": oauth2_settings.OIDC_SUBJECT_TYPES_SUPPORTED,
            "id_token_signing_alg_values_supported": signing_algorithms,
            "token_endpoint_auth_methods_supported": (
                oauth2_settings.OIDC_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED
            ),
            "code_challenge_methods_supported": bcp_filter_code_challenge_methods(
                [key for key, _ in AbstractGrant.CODE_CHALLENGE_METHODS]
            ),
            "claims_supported": oidc_claims,
            # OIDC Core 5.5 claims request parameter.
            "claims_parameter_supported": oauth2_settings.OIDC_CLAIMS_PARAMETER_ENABLED,
            "prompt_values_supported": ["none", "login"],
            # draft-ietf-oauth-client-id-metadata-document: kept in sync with the
            # RFC 8414 metadata endpoint so the two discovery documents agree.
            "client_id_metadata_document_supported": oauth2_settings.CIMD_ENABLED,
            # Request objects (OpenID Connect Core 1.0 section 6), published
            # explicitly whether or not they are enabled.
            **request_objects.discovery_metadata(),
        }
        # OIDC Discovery: required whenever a JWT client authentication method
        # (RFC 7523 private_key_jwt / client_secret_jwt) is advertised above.
        auth_signing_algs = client_assertions.token_endpoint_auth_signing_algs(
            oauth2_settings.OIDC_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED
        )
        if auth_signing_algs:
            data["token_endpoint_auth_signing_alg_values_supported"] = auth_signing_algs
        # OpenID Connect Discovery 1.0 section 3 (OPTIONAL): UserInfo responses are signed
        # (OpenID Connect Core 1.0 section 5.3.2) only with RS256 and the server's RSA key,
        # and only by a server class that can.
        if userinfo_signing_available():
            data["userinfo_signing_alg_values_supported"] = [Application.RS256_ALGORITHM]
        # OpenID Connect Discovery 1.0 section 3: registration_endpoint is RECOMMENDED.
        # Advertise it exactly as the RFC 8414 metadata does: gated on the setting,
        # because the route stays registered while the view 404s with DCR off.
        if oauth2_settings.DCR_ENABLED:
            registration_url = self._get_endpoint_url(request, "dcr-register")
            if registration_url:
                data["registration_endpoint"] = registration_url
        if oauth2_settings.COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS:
            data["authorization_response_iss_parameter_supported"] = True
        # OpenID Connect Discovery 1.0 section 3 (OPTIONAL): the acr values the
        # validator's get_acr() can report.
        if oauth2_settings.OIDC_ACR_VALUES_SUPPORTED:
            data["acr_values_supported"] = list(oauth2_settings.OIDC_ACR_VALUES_SUPPORTED)
        if oauth2_settings.OIDC_RP_INITIATED_REGISTRATION_ENABLED:
            data["prompt_values_supported"].append("create")

        if oauth2_settings.OIDC_BACKCHANNEL_LOGOUT_ENABLED:
            data["backchannel_logout_supported"] = True
            # We need to issue SID claims on tokens to support this.
            data["backchannel_logout_session_supported"] = False

        if oauth2_settings.OIDC_RP_INITIATED_LOGOUT_ENABLED:
            data["end_session_endpoint"] = self._get_endpoint_url(
                request, "rp-initiated-logout", required=True
            )
        response = JsonResponse(data)
        response["Access-Control-Allow-Origin"] = "*"
        return response


@method_decorator(login_not_required, name="dispatch")
class JwksInfoView(OIDCOnlyMixin, View):
    """
    View used to show oidc json web key set document
    """

    def get(self, request, *args, **kwargs):
        keys = []
        if oauth2_settings.OIDC_RSA_PRIVATE_KEY:
            for pem in [
                oauth2_settings.OIDC_RSA_PRIVATE_KEY,
                *oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE,
            ]:
                key = jwk_from_pem(pem)
                data = {"alg": "RS256", "use": "sig", "kid": key.thumbprint()}
                data.update(json.loads(key.export_public()))
                keys.append(data)
        response = JsonResponse({"keys": keys})
        response["Access-Control-Allow-Origin"] = "*"
        response["Cache-Control"] = (
            "public, "
            + f"max-age={oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS}, "
            + f"stale-while-revalidate={oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS}, "
            + f"stale-if-error={oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS}"
        )
        return response


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
class UserInfoView(OIDCOnlyMixin, AuthorizationServerViewMixin, View):
    """
    View used to show Claims about the authenticated End-User

    `OpenID Connect Core 1.0 §5.3
    <https://openid.net/specs/openid-connect-core-1_0.html#UserInfo>`_ says the UserInfo
    Endpoint SHOULD support CORS so JavaScript Clients can reach it, so the endpoint
    answers the preflight ``OPTIONS`` request and sends
    ``Access-Control-Allow-Origin: *`` on its responses. The wildcard cannot be narrowed
    to the requesting application's ``allowed_origins``: a preflight carries no bearer
    token, so there is no application to resolve at that point. It is safe because the
    UserInfo response is only released to a caller holding a valid access token, and
    ``Access-Control-Allow-Credentials`` is never sent, so browsers will not attach
    ambient cookies. Set ``OIDC_USERINFO_CORS_ENABLED`` to ``False`` to opt out.
    """

    def options(self, request: HttpRequest, *args, **kwargs) -> HttpResponse:
        response = super().options(request, *args, **kwargs)
        if oauth2_settings.OIDC_USERINFO_CORS_ENABLED:
            response["Access-Control-Allow-Origin"] = "*"
            response["Access-Control-Allow-Methods"] = "GET, POST"
            # A UserInfo request authenticates with a bearer token, which is not a CORS
            # safelisted request header, hence the preflight this answers.
            response["Access-Control-Allow-Headers"] = "Authorization"
        return response

    def get(self, request, *args, **kwargs):
        return self._create_userinfo_response(request)

    def post(self, request, *args, **kwargs):
        return self._create_userinfo_response(request)

    def _create_userinfo_response(self, request: HttpRequest) -> HttpResponse:
        url, headers, body, status = self.create_userinfo_response(request)
        response = HttpResponse(content=body or "", status=status)

        for k, v in headers.items():
            response[k] = v
        if oauth2_settings.OIDC_USERINFO_CORS_ENABLED:
            # Set after oauthlib's headers so the endpoint is reachable cross-origin for
            # error responses (e.g. 401) too, which is what lets a JavaScript client see
            # that its token was rejected instead of an opaque network failure.
            response["Access-Control-Allow-Origin"] = "*"
        return response


def _load_id_token(token: str) -> tuple[AbstractIDToken | None, dict | None]:
    """
    Loads an IDToken given its string representation for use with RP-Initiated Logout.
    Depending on the configuration expired tokens may be loaded.

    A tuple `(IDToken, claims)` is returned, with three possible outcomes:

    - `(IDToken, claims)` when the token verified and its IDToken is still stored.
    - `(None, claims)` when the token verified but its IDToken is no longer stored, which means the
      End-User is not logged in with the OP at the requesting RP.
    - `(None, None)` when the token could not be verified at all, or is not an ID Token: a JWT that
      verifies with the OP key but has no `jti`, such as a signed UserInfo response.

    Callers must distinguish the last two: the second is not an error, because RP-Initiated Logout
    requests are idempotent, while the third must be rejected.
    """
    IDToken = get_id_token_model()
    validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()

    # Fails closed: `None` when the token cannot be parsed or names no application with a
    # usable key, also when a subclass overrides `_get_key_for_token` with a body that raises.
    key = _get_key_for_unverified_token(validator, token)
    if not key:
        return None, None

    try:
        if oauth2_settings.OIDC_RP_INITIATED_LOGOUT_ACCEPT_EXPIRED_TOKENS:
            # Only check the following while loading the JWT
            # - claims are dict
            # - the Claims defined in RFC7519 if present have the correct type (string, integer, etc.)
            # The claim contents are not validated. `exp` and `nbf` in particular are not validated.
            check_claims = {}
        else:
            # Also validate the `exp` (expiration time) and `nbf` (not before) claims.
            check_claims = None
        jwt_token = jwt.JWT(key=key, jwt=token, check_claims=check_claims)
        claims = json.loads(jwt_token.claims)
    except (JWException, JWTExpired, ValueError):
        # The token could not be verified. ValueError: `jwt.JWT` only reads the compact
        # serialization, while the peek in `_get_key_for_token` also parses the JSON ones.
        return None, None

    if "jti" not in claims:
        # Every ID Token this OP issues has a jti. A verified JWT without one is another JWT
        # signed with the OP key, such as a signed UserInfo response, and not an ID Token.
        return None, None

    # Assumption: the `sub` claim and `user` property of the corresponding IDToken Object point to the
    # same user.
    # To verify that the IDToken was intended for the user it is therefore sufficient to check the `user`
    # attribute on the IDToken Object later on, when there is one.
    #
    # When the IDToken is gone there is no such object to check, and the user is deliberately *not*
    # resolved from the `sub` claim instead. Leaving it unresolved keeps `token_user` as `None`, which
    # makes `must_prompt()` prompt an End-User who still has an OP session, as the specification
    # requires when the ID Token does not belong to the current OP session with the RP. Resolving the
    # user from `sub` here would skip that prompt without any evidence of a session, and so would turn
    # a leaked stale ID Token into a silent logout.

    try:
        return IDToken.objects.get(jti=claims["jti"]), claims
    except IDToken.DoesNotExist:
        # The token was verified but is no longer stored, which means the End-User is not logged in with
        # the OP at the requesting RP. This happens once another RP has logged the same user out, as
        # `do_logout()` deletes their ID Tokens. The verified claims are still returned so that callers
        # can tell this apart from a token that could not be verified at all.
        return None, claims


def _get_application_from_claims(claims: dict) -> Application | None:
    """
    Resolves the Application an ID Token was issued for from its `aud` claim.

    This is used when the corresponding IDToken is no longer stored.

    `aud` can be relied upon because it is covered by the signature `_load_id_token()` has already
    verified, and this OP only ever sets it to the issuing client's `client_id`, which is unique. Note
    that verification alone does not identify the RP: under `RS256` every Application signs with the
    same OP key, so a signature that verifies for one RS256 Application verifies for all of them. It
    is `aud` that names the RP, not the key that checked the signature.

    For a deployment that issues a multi-valued `aud`, `_get_client_by_audience()` returns one member
    of it, and which one is not defined -- it is a `.first()` over an unordered queryset. Such a
    deployment should override that hook, which exists to be overridden, if it needs a particular
    member chosen.
    """
    validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()
    return validator._get_client_by_audience(claims.get("aud", []))


def _validate_claims(request, claims):
    """
    Validates the claims of an IDToken for use with OIDC RP-Initiated Logout.
    """
    validator = oauth2_settings.OAUTH2_VALIDATOR_CLASS()

    # Verification of `iss` claim is mandated by OIDC RP-Initiated Logout specs.
    if "iss" not in claims or claims["iss"] != validator.get_oidc_issuer_endpoint(request):
        # IDToken was not issued by this OP, or it can not be verified.
        return False

    return True


@method_decorator(login_not_required, name="dispatch")
class RPInitiatedLogoutView(OIDCLogoutOnlyMixin, FormView):
    template_name = "oauth2_provider/logout_confirm.html"
    form_class = ConfirmLogoutForm
    # Only delete tokens for Application whose client type and authorization
    # grant type are in the respective lists.
    token_deletion_client_types = [
        Application.CLIENT_PUBLIC,
        Application.CLIENT_CONFIDENTIAL,
    ]
    token_deletion_grant_types = [
        Application.GRANT_AUTHORIZATION_CODE,
        Application.GRANT_IMPLICIT,
        Application.GRANT_PASSWORD,
        Application.GRANT_CLIENT_CREDENTIALS,
        Application.GRANT_OPENID_HYBRID,
    ]

    def get_initial(self):
        return {
            "id_token_hint": self.oidc_data.get("id_token_hint", None),
            "logout_hint": self.oidc_data.get("logout_hint", None),
            "client_id": self.oidc_data.get("client_id", None),
            "post_logout_redirect_uri": self.oidc_data.get("post_logout_redirect_uri", None),
            "state": self.oidc_data.get("state", None),
            "ui_locales": self.oidc_data.get("ui_locales", None),
        }

    def dispatch(self, request, *args, **kwargs):
        self.oidc_data = {}
        return super().dispatch(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        id_token_hint = request.GET.get("id_token_hint")
        client_id = request.GET.get("client_id")
        post_logout_redirect_uri = request.GET.get("post_logout_redirect_uri")
        state = request.GET.get("state")

        try:
            application, token_user = self.validate_logout_request(
                id_token_hint=id_token_hint,
                client_id=client_id,
                post_logout_redirect_uri=post_logout_redirect_uri,
            )
        except OIDCError as error:
            return self.error_response(error)

        if not self.must_prompt(token_user):
            return self.do_logout(application, post_logout_redirect_uri, state, token_user)

        self.oidc_data = {
            "id_token_hint": id_token_hint,
            "client_id": client_id,
            "post_logout_redirect_uri": post_logout_redirect_uri,
            "state": state,
        }
        form = self.get_form(self.get_form_class())
        kwargs["form"] = form
        if application:
            kwargs["application"] = application

        return self.render_to_response(self.get_context_data(**kwargs))

    def form_valid(self, form):
        id_token_hint = form.cleaned_data.get("id_token_hint")
        client_id = form.cleaned_data.get("client_id")
        post_logout_redirect_uri = form.cleaned_data.get("post_logout_redirect_uri")
        state = form.cleaned_data.get("state")

        try:
            application, token_user = self.validate_logout_request(
                id_token_hint=id_token_hint,
                client_id=client_id,
                post_logout_redirect_uri=post_logout_redirect_uri,
            )

            if not self.must_prompt(token_user) or form.cleaned_data.get("allow"):
                return self.do_logout(application, post_logout_redirect_uri, state, token_user)
            else:
                raise LogoutDenied()

        except OIDCError as error:
            return self.error_response(error)

    def validate_post_logout_redirect_uri(self, application, post_logout_redirect_uri):
        """
        Validate the OIDC RP-Initiated Logout Request post_logout_redirect_uri parameter
        """

        if not post_logout_redirect_uri:
            return

        if not application:
            raise InvalidOIDCClientError()
        scheme = urlparse(post_logout_redirect_uri)[0]
        if not scheme:
            raise InvalidOIDCRedirectURIError("A Scheme is required for the redirect URI.")
        if oauth2_settings.OIDC_RP_INITIATED_LOGOUT_STRICT_REDIRECT_URIS and (
            scheme == "http" and application.client_type != "confidential"
        ):
            raise InvalidOIDCRedirectURIError("http is only allowed with confidential clients.")
        if scheme not in application.get_allowed_schemes():
            raise InvalidOIDCRedirectURIError(f'Redirect to scheme "{scheme}" is not permitted.')
        if not application.post_logout_redirect_uri_allowed(post_logout_redirect_uri):
            raise InvalidOIDCRedirectURIError("This client does not have this redirect uri registered.")

    def validate_logout_request_user(
        self, id_token_hint: str | None, client_id: str | None
    ) -> tuple[AbstractIDToken | None, dict | None]:
        """
        Validate the an OIDC RP-Initiated Logout Request user

        `(id_token, claims)` is returned. `claims` are the verified claims of `id_token_hint`, if one was
        given. `id_token` is the stored IDToken that `id_token_hint` refers to; it is `None` when that
        IDToken is no longer stored, meaning the End-User is not logged in with the OP at that RP.

        Note for subclasses overriding this: it previously returned the `IDToken` alone, and now
        returns a tuple.
        """

        if not id_token_hint:
            return None, None

        # Only basic validation has been done on the IDToken at this point.
        id_token, claims = _load_id_token(id_token_hint)

        if not claims or not _validate_claims(self.request, claims):
            raise InvalidIDTokenError()

        # If both id_token_hint and client_id are given it must be verified that they match.
        if client_id:
            # When the IDToken is no longer stored, the requesting RP is recovered from the verified
            # `aud` claim so that this check is still enforced. Not being able to resolve it counts as
            # a mismatch.
            application = id_token.application if id_token else _get_application_from_claims(claims)
            if application is None or application.client_id != client_id:
                raise ClientIdMissmatch()

        return id_token, claims

    def get_request_application(
        self,
        id_token: AbstractIDToken | None,
        client_id: str | None,
        claims: dict | None = None,
    ) -> Application | None:
        """
        Resolve the Application that is requesting the logout.

        Note for subclasses overriding this: `claims` is new, and is the verified claims of the
        `id_token_hint`. It is what identifies the requesting RP when `id_token` is `None` because
        the IDToken is no longer stored.
        """
        if client_id:
            return get_application_model().objects.get(client_id=client_id)
        if id_token:
            return id_token.application
        if claims:
            # `id_token_hint` was verified but its IDToken is no longer stored. The requesting RP is
            # recovered from the verified `aud` claim so that `post_logout_redirect_uri` is still
            # validated against the Application that asked for the logout.
            return _get_application_from_claims(claims)

    def validate_logout_request(self, id_token_hint, client_id, post_logout_redirect_uri):
        """
        Validate an OIDC RP-Initiated Logout Request.
        `(application, token_user)` is returned.

        If it is set, `application` is the Application that is requesting the logout.
        `token_user` is the id_token user, which will used to revoke the tokens if found.

        The `id_token_hint` will be validated if given. If both `client_id` and `id_token_hint` are given they
        will be validated against each other.
        """

        id_token, claims = self.validate_logout_request_user(id_token_hint, client_id)
        application = self.get_request_application(id_token, client_id, claims)
        self.validate_post_logout_redirect_uri(application, post_logout_redirect_uri)

        return application, id_token.user if id_token else None

    def must_prompt(self, token_user):
        """
        per: https://openid.net/specs/openid-connect-rpinitiated-1_0.html

        > At the Logout Endpoint, the OP SHOULD ask the End-User whether to log
        > out of the OP as well. Furthermore, the OP MUST ask the End-User this
        > question if an id_token_hint was not provided or if the supplied ID
        > Token does not belong to the current OP session with the RP and/or
        > currently logged in End-User.

        """

        if not self.request.user.is_authenticated:
            """
            > the OP MUST ask ask the End-User whether to log out of the OP as

            If the user does not have an active session with the OP, they cannot
            end their OP session, so there is nothing to prompt for. This occurs
            in cases where the user has logged out of the OP via another channel
            such as the OP's own logout page, session timeout or another RP's
            logout page.
            """
            return False

        if oauth2_settings.OIDC_RP_INITIATED_LOGOUT_ALWAYS_PROMPT:
            """
            > At the Logout Endpoint, the OP SHOULD ask the End-User whether to
            > log out of the OP as well

            The admin has configured the OP to always prompt the userfor logout
            per the SHOULD recommendation.
            """
            return True

        if token_user is None:
            """
            > the OP MUST ask ask the End-User whether to log out of the OP as
            > well if the supplied ID Token does not belong to the current OP
            > session with the RP.

            token_user will only be populated if an ID token was found for the
            RP (Application) that is requesting the logout. If token_user is not
            then we must prompt the user.
            """
            return True

        if token_user != self.request.user:
            """
            > the OP MUST ask ask the End-User whether to log out of the OP as
            > well if the supplied ID Token does not belong to the logged in
            > End-User.

            is_authenticated indicates that there is a logged in user and was
            tested in the first condition.
            token_user != self.request.user indicates that the token does not
            belong to the logged in user, Therefore we need to prompt the user.
            """
            return True

        """ We didn't find a reason to prompt the user """
        return False

    def do_logout(self, application=None, post_logout_redirect_uri=None, state=None, token_user=None):
        user = token_user or self.request.user
        # Work out who to notify before the ID Tokens that identify them are deleted
        # below, and take ownership of the dispatch so the user_logged_out receiver does
        # not also fire: it runs before django.contrib.auth.logout() flushes the session,
        # and no relying party should be able to delay -- or, if the worker dies mid-
        # request, prevent -- either the flush or the token deletion. RP-Initiated Logout
        # 1.0 section 2 only requires the notifications to precede the post-logout
        # redirect, which they still do.
        #
        # The notifications go to the RPs of the End-User whose OP session this request
        # ends -- section 2 has the OP notify "any RPs logged in as that End-User" as part
        # of logging them out -- which is the logged-in user, not whoever the
        # id_token_hint names. When nobody is logged in, no session ends and nobody is
        # notified: otherwise anyone holding a user's ID Token, which is accepted after it
        # expires, could log that user out of every RP without being asked.
        session_user = self.request.user if self.request.user.is_authenticated else None
        logout_targets = collect_backchannel_logout_targets(session_user, initiating_application=application)
        setattr(self.request, DISPATCHED_ATTR, True)
        # Delete Access Tokens if a user was found
        if oauth2_settings.OIDC_RP_INITIATED_LOGOUT_DELETE_TOKENS and not isinstance(user, AnonymousUser):
            AccessToken = get_access_token_model()
            RefreshToken = get_refresh_token_model()
            access_tokens_to_delete = AccessToken.objects.filter(
                user=user,
                application__client_type__in=self.token_deletion_client_types,
                application__authorization_grant_type__in=self.token_deletion_grant_types,
            )
            # This queryset has to be evaluated eagerly. The queryset would be empty with lazy evaluation
            # because `access_tokens_to_delete` represents an empty queryset once `refresh_tokens_to_delete`
            # is evaluated as all AccessTokens have been deleted.
            refresh_tokens_to_delete = list(
                RefreshToken.objects.filter(access_token__in=access_tokens_to_delete)
            )
            for token in access_tokens_to_delete:
                # Delete the token and its corresponding refresh and IDTokens.
                if token.id_token:
                    token.id_token.revoke()
                token.revoke()
            for refresh_token in refresh_tokens_to_delete:
                refresh_token.revoke()
        # Logout in Django
        logout(self.request)
        # Best-effort, and only now that everything that must happen has: a logout token
        # is delivered over the network to an endpoint the relying party controls. Under
        # ATOMIC_REQUESTS the revocation and the flush are not done until they commit, so
        # wait for that -- still before the redirect leaves the view's transaction. With no
        # transaction open, on_commit() runs it at once. Where the tokens and the session
        # live on different databases, this waits on the tokens' one.
        if logout_targets:
            using = router.db_for_write(get_id_token_model())
            connection = transaction.get_connection(using)
            if connection.in_atomic_block or connection.get_autocommit():
                transaction.on_commit(partial(send_backchannel_logout_requests, logout_targets), using=using)
            else:
                # Manual transaction management, where on_commit() is refused: the project
                # commits when it chooses, which this cannot wait for.
                send_backchannel_logout_requests(logout_targets)
        # Redirect
        if post_logout_redirect_uri:
            if state:
                return OAuth2ResponseRedirect(
                    add_params_to_uri(post_logout_redirect_uri, [("state", state)]),
                    application.get_allowed_schemes(),
                )
            else:
                return OAuth2ResponseRedirect(post_logout_redirect_uri, application.get_allowed_schemes())
        else:
            return OAuth2ResponseRedirect(
                self.request.build_absolute_uri("/"),
                oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES,
            )

    def error_response(self, error):
        error_response = {"error": error}
        return self.render_to_response(error_response, status=error.status_code)
