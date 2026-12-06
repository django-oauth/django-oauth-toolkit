import base64
import binascii
import hashlib
import inspect
import json
import logging
import uuid
from collections import OrderedDict
from datetime import datetime, timedelta
from datetime import timezone as datetime_timezone
from urllib.parse import unquote_plus

from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.hashers import check_password, identify_hasher
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import IntegrityError, router, transaction
from django.http import HttpRequest
from django.utils import dateformat, timezone
from django.utils.crypto import constant_time_compare
from django.utils.timezone import make_aware
from django.utils.translation import gettext_lazy as _
from jwcrypto import jwk, jws, jwt
from jwcrypto.common import JWException
from jwcrypto.jwt import JWTExpired
from oauthlib.common import Request as OauthlibRequest
from oauthlib.oauth2.rfc6749 import errors, utils
from oauthlib.oauth2.rfc8628.grant_types import DeviceCodeGrant
from oauthlib.openid import RequestValidator

from .authorization_server import cimd, client_assertions, rfc7523
from .authorization_server.oidc.claims import (
    claim_value_matches,
    normalize_claims_request,
    requests_claim_value,
    safe_normalize_claims_request,
)
from .authorization_server.oidc.server import signs_userinfo_for
from .authorization_server.response_modes import response_mode_permitted
from .core.bcp import bcp_compliant
from .core.exceptions import FatalClientError
from .core.scopes import get_scopes_backend
from .core.utils import device_grant_error, jwk_from_pem
from .models import (
    AbstractAccessToken,
    AbstractApplication,
    AbstractIDToken,
    AbstractRefreshToken,
    get_access_token_model,
    get_application_model,
    get_device_grant_model,
    get_grant_model,
    get_id_token_model,
    get_refresh_token_model,
    refresh_token_expire_timedelta,
    revoke_access_token,
    set_token_value,
)

# Re-exported for backward compatibility: these RFC 8707 helpers used to live in
# this module and were part of its public API (e.g. the historical
# RESOURCE_SERVER_TOKEN_RESOURCE_VALIDATOR default pointed here). They now live in
# oauth2_provider.resource_server.validators; keep the old import path working.
from .resource_server.validators import (
    _SCHEME_DEFAULT_PORTS,  # noqa: F401
    ResourceServerValidatorMixin,
    _parse_and_validate_uri,
    is_valid_resource_uri,
    validate_resource_as_url_prefix,
)
from .settings import coerce_expires_in, oauth2_settings


# Public API of this module. ``is_valid_resource_uri`` and
# ``validate_resource_as_url_prefix`` are re-exported from
# ``resource_server.validators`` for backward compatibility (listing them here
# also marks the re-export imports above as intentional public API).
__all__ = [
    "OAuth2Validator",
    "GRANT_TYPE_MAPPING",
    "is_valid_resource_uri",
    "validate_resource_as_url_prefix",
]


log = logging.getLogger("oauth2_provider")

GRANT_TYPE_MAPPING = {
    "authorization_code": (
        AbstractApplication.GRANT_AUTHORIZATION_CODE,
        AbstractApplication.GRANT_OPENID_HYBRID,
    ),
    "password": (AbstractApplication.GRANT_PASSWORD,),
    "client_credentials": (AbstractApplication.GRANT_CLIENT_CREDENTIALS,),
    "refresh_token": (
        AbstractApplication.GRANT_AUTHORIZATION_CODE,
        AbstractApplication.GRANT_DEVICE_CODE,
        AbstractApplication.GRANT_PASSWORD,
        AbstractApplication.GRANT_CLIENT_CREDENTIALS,
        AbstractApplication.GRANT_OPENID_HYBRID,
    ),
    "urn:ietf:params:oauth:grant-type:device_code": (AbstractApplication.GRANT_DEVICE_CODE,),
    "urn:ietf:params:oauth:grant-type:jwt-bearer": (AbstractApplication.GRANT_JWT_BEARER,),
}

Application = get_application_model()
AccessToken = get_access_token_model()
IDToken = get_id_token_model()
Grant = get_grant_model()
RefreshToken = get_refresh_token_model()
UserModel = get_user_model()


def _peek_unverified_claims(token: str) -> dict | None:
    """
    The claims of a JWS nobody has verified yet, or `None` when *token* is not a JWS or its
    payload is not a JSON object. Nothing peeked here is trusted.
    """
    unverified_token = jws.JWS()
    try:
        unverified_token.deserialize(token)
        payload = unverified_token.objects["payload"]
        if isinstance(payload, str):
            # A JSON serialization whose header sets "b64": false leaves the payload as the
            # JSON string that was sent, not as the bytes it encodes.
            payload = payload.encode("utf-8")
        if not isinstance(payload, bytes):
            # The same header also lets the payload be any other JSON type, such as a number.
            return None
        claims = json.loads(payload.decode("utf-8"))
    except (JWException, ValueError, KeyError, UnicodeDecodeError, RecursionError):
        # RecursionError: JSON nested deeper than the parser can follow.
        return None
    return claims if isinstance(claims, dict) else None


#: The most `aud` members a token may carry. No ID Token this OP issues names this many
#: applications, so a token that does is not one of ours, and its `aud` would only cost the
#: client lookup a bound parameter per member. A backend that binds every value refuses a
#: lookup that long: SQLite accepts 32766 of them (999 on older builds). So the list is
#: refused before the lookup is made, whichever backend serves it.
_MAX_AUDIENCES = 100


def _is_usable_audience(audience: object) -> bool:
    """
    Whether an unverified `aud` claim can name an application: a string or a non-empty list
    of strings (RFC 7519 section 4.1.3), none of which holds a NUL or a lone surrogate. A
    JSON escape can produce both, no client_id holds either, and a database lookup can raise
    on both (PostgreSQL refuses a NUL with `DataError`).
    """
    audiences = [audience] if isinstance(audience, str) else audience
    if not isinstance(audiences, list) or not audiences or len(audiences) > _MAX_AUDIENCES:
        return False
    try:
        for aud in audiences:
            if not isinstance(aud, str) or "\x00" in aud:
                return False
            aud.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _get_key_for_unverified_token(validator: "OAuth2Validator", token: str) -> jwk.JWK | None:
    """
    `validator._get_key_for_token(token)` for its callers, which hand it a token nobody
    has verified yet.

    `OAuth2Validator._get_key_for_token` fails closed by itself. A subclass that overrides
    it, for instance with the body it had before it did, may still raise on a token it
    cannot parse or on an application without a key, and may hand the database an `aud` it
    refuses. So an override is only given a token that parses and whose `aud`, when there
    is one, can name an application, and whatever it still raises rejects the token
    instead of ending the request in an unhandled error.
    """
    if type(validator)._get_key_for_token is not OAuth2Validator._get_key_for_token:
        claims = _peek_unverified_claims(token)
        if claims is None or ("aud" in claims and not _is_usable_audience(claims["aud"])):
            return None
    try:
        return validator._get_key_for_token(token)
    except ImproperlyConfigured as exc:
        log.error("Rejecting an ID Token, the key to verify it could not be loaded: %s", exc)
    except (JWException, ValueError, KeyError, TypeError, RecursionError) as exc:
        log.debug("Rejecting an ID Token that could not be parsed: %r", exc)
    return None


class OAuth2Validator(ResourceServerValidatorMixin, RequestValidator):
    # Return the given claim only if the given scope is present.
    # Extended as needed for non-standard OIDC claims/scopes.
    # Override by setting to None to ignore scopes.
    # see https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims
    # For example, for the "nickname" claim, you need the "profile" scope.
    oidc_claim_scope = {
        "sub": "openid",
        "name": "profile",
        "family_name": "profile",
        "given_name": "profile",
        "middle_name": "profile",
        "nickname": "profile",
        "preferred_username": "profile",
        "profile": "profile",
        "picture": "profile",
        "website": "profile",
        "gender": "profile",
        "birthdate": "profile",
        "zoneinfo": "profile",
        "locale": "profile",
        "updated_at": "profile",
        "email": "email",
        "email_verified": "email",
        "address": "address",
        "phone_number": "phone",
        "phone_number_verified": "phone",
    }

    # Scope values whose claims OIDC Core §5.4 returns from the UserInfo endpoint, not
    # the ID Token, when an access token is issued. Applied only when
    # OIDC_COMPLIANT_SCOPE_CLAIMS is enabled.
    # see https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims
    oidc_userinfo_only_scopes = ("profile", "email", "address", "phone")

    def _extract_basic_auth(self, request):
        """
        Return authentication string if request contains basic auth credentials,
        otherwise return None
        """
        auth = request.headers.get("HTTP_AUTHORIZATION", None)
        if not auth:
            return None

        split = auth.split(" ", 1)
        if len(split) != 2:
            return None
        auth_type, auth_string = split

        if auth_type != "Basic":
            return None

        return auth_string

    def _check_secret(self, provided_secret, stored_secret):
        """
        Checks whether the provided client secret is valid.

        Supports both hashed and unhashed secrets.
        """
        try:
            identify_hasher(stored_secret)
            return check_password(provided_secret, stored_secret)
        except ValueError:  # Raised if the stored_secret is not hashed.
            return constant_time_compare(provided_secret, stored_secret)

    def _authenticate_basic_auth(self, request):
        """
        Authenticates with HTTP Basic Auth.

        Note: as stated in rfc:`2.3.1`, client_id and client_secret must be encoded with
        "application/x-www-form-urlencoded" encoding algorithm.
        """
        auth_string = self._extract_basic_auth(request)
        if not auth_string:
            return False

        try:
            encoding = request.encoding or settings.DEFAULT_CHARSET or "utf-8"
        except AttributeError:
            encoding = "utf-8"

        try:
            b64_decoded = base64.b64decode(auth_string)
        except (TypeError, binascii.Error):
            # auth_string is the base64 of "client_id:client_secret"; never log it.
            log.debug("Failed basic auth: credentials can't be decoded as base64")
            return False

        try:
            auth_string_decoded = b64_decoded.decode(encoding)
        except UnicodeDecodeError:
            # auth_string is the base64 of "client_id:client_secret"; never log it.
            log.debug("Failed basic auth: credentials can't be decoded as unicode by %r", encoding)
            return False

        try:
            client_id, client_secret = map(unquote_plus, auth_string_decoded.split(":", 1))
        except ValueError:
            log.debug("Failed basic auth, Invalid base64 encoding.")
            return False

        if self._load_application(client_id, request) is None:
            log.debug("Failed basic auth: Application %s does not exist" % client_id)
            return False
        elif request.client.client_id != client_id:
            log.debug("Failed basic auth: wrong client id %s" % client_id)
            return False
        elif request.client.token_endpoint_auth_method in AbstractApplication.JWT_AUTH_METHODS:
            # RFC 9700 section 2.5: a client registered for JWT client
            # authentication (RFC 7523) must use it; a leaked secret must not
            # open a weaker side door.
            # request.client.client_id (from the loaded Application) rather than
            # the credential-derived client_id, so nothing tainted by the
            # Authorization header reaches the log.
            log.debug(
                "Failed basic auth: client %s is registered for %s and must use a client assertion",
                request.client.client_id,
                request.client.token_endpoint_auth_method,
            )
            return False
        elif (
            request.client.client_type == "public"
            and request.grant_type == "urn:ietf:params:oauth:grant-type:device_code"
        ):
            return True
        elif not self._check_secret(client_secret, request.client.client_secret):
            log.debug("Failed basic auth: wrong client secret for client_id %s", client_id)
            return False
        else:
            return True

    def _authenticate_request_body(self, request):
        """
        Try to authenticate the client using client_id and client_secret
        parameters included in body.

        Remember that this method is NOT RECOMMENDED and SHOULD be limited to
        clients unable to directly utilize the HTTP Basic authentication scheme.
        See rfc:`2.3.1` for more details.
        """
        # TODO: check if oauthlib has already unquoted client_id and client_secret
        try:
            client_id = request.client_id
            client_secret = getattr(request, "client_secret", "") or ""
        except AttributeError:
            return False

        if self._load_application(client_id, request) is None:
            log.debug("Failed body auth: Application %s does not exists" % client_id)
            return False
        elif request.client.token_endpoint_auth_method in AbstractApplication.JWT_AUTH_METHODS:
            # See _authenticate_basic_auth: JWT-registered clients may only
            # authenticate with a client assertion.
            log.debug(
                "Failed body auth: client %s is registered for %s and must use a client assertion",
                request.client.client_id,
                request.client.token_endpoint_auth_method,
            )
            return False
        elif (
            request.client.client_type == "public"
            and request.grant_type == "urn:ietf:params:oauth:grant-type:device_code"
        ):
            return True
        elif not self._check_secret(client_secret, request.client.client_secret):
            log.debug("Failed body auth: wrong client secret for client_id %s", client_id)
            return False
        else:
            return True

    def _load_application(self, client_id: str, request: OauthlibRequest) -> AbstractApplication | None:
        """
        If request.client was not set, load application instance for given
        client_id and store it in request.client

        When CIMD is enabled and client_id is a metadata-document URL, this may
        additionally fetch that URL and persist an Application on first sight (or
        re-fetch a stale one), so a lookup here can perform network I/O and a
        write to the default database. A stored CIMD application registered with
        an authentication method this server no longer registers is not loaded.
        """
        if request.client:
            # check for cached client, to save the db hit if this has already been loaded
            if not isinstance(request.client, Application):
                # resetting request.client (client_id=%r):
                # not an Application, something else set request.client erroneously
                request.client = None
            elif request.client.client_id != client_id:
                # resetting request.client (client_id=%r):
                # request.client.client_id does not match the given client_id
                request.client = None
            elif not request.client.is_usable(request):
                # resetting request.client (client_id=%r):
                # request.client is a valid Application, but is not usable
                request.client = None
            else:
                # request.client is a valid Application, reusing it
                return request.client
        try:
            # cache not hit, loading application from database for client_id %r
            client = Application.objects.get(client_id=client_id)
        except Application.DoesNotExist:
            # Not stored yet: the client_id may be a Client ID Metadata Document
            # URL we can fetch and persist on first sight. Returns None when CIMD
            # is disabled or the id is not a resolvable CIMD URL.
            client = cimd.resolve_cimd_application(client_id, request=request)
            if client is not None and client.is_usable(request) and cimd.is_usable_registration(client):
                request.client = client
                return request.client
            return None
        except ValueError:
            # Some database backends (e.g. PostgreSQL via psycopg2)
            # raise ValueError instead of executing the query at all
            # when client_id contains characters they can't represent
            # in a string literal (most notably a NUL/0x00 byte). No
            # legitimate client_id could ever contain such a byte, so
            # treat this the same as "no matching Application found"
            # rather than letting it propagate into a 500 error.
            # See GH #1006.
            return None
        client = cimd.refresh_if_stale(client, request=request)
        if not client.is_usable(request) or not cimd.is_usable_registration(client):
            # Failed to load application: Application %r is not usable
            return None
        request.client = client
        # Loaded application with client_id %r from database
        return request.client

    def _set_oauth2_error_on_request(self, request, access_token, scopes):
        if access_token is None:
            error = OrderedDict(
                [
                    ("error", "invalid_token"),
                    ("error_description", _("The access token is invalid.")),
                ]
            )
        elif access_token.is_expired():
            error = OrderedDict(
                [
                    ("error", "invalid_token"),
                    ("error_description", _("The access token has expired.")),
                ]
            )
        elif not access_token.allow_scopes(scopes):
            error = OrderedDict(
                [
                    ("error", "insufficient_scope"),
                    ("error_description", _("The access token is valid but does not have enough scope.")),
                ]
            )
        else:
            log.warning("OAuth2 access token is invalid for an unknown reason.")
            error = OrderedDict(
                [
                    ("error", "invalid_token"),
                ]
            )
        request.oauth2_error = error
        return request

    def client_authentication_required(self, request, *args, **kwargs):
        """
        Determine if the client has to be authenticated

        This method is called only for grant types that supports client authentication:
            * Authorization code grant
            * Resource owner password grant
            * Refresh token grant

        If the request contains authorization headers, always authenticate the client
        no matter the grant type.

        If the request does not contain authorization headers, proceed with authentication
        only if the client is of type `Confidential`.

        If something goes wrong, call oauthlib implementation of the method.
        """
        # An RFC 7523 client assertion is client authentication by definition.
        # Presence of either parameter counts (even empty), so a malformed or
        # partial assertion attempt fails closed in authenticate_client instead
        # of slipping through as an unauthenticated public-client request.
        if self._presents_client_assertion(request):
            return True

        if self._extract_basic_auth(request):
            return True

        try:
            if request.client_id and request.client_secret:
                return True
        except AttributeError:
            log.debug("Client ID or client secret not provided...")
            pass

        self._load_application(request.client_id, request)
        log.debug("Determining if client authentication is required for client %r", request.client)
        if request.client:
            return request.client.client_type == AbstractApplication.CLIENT_CONFIDENTIAL

        return super().client_authentication_required(request, *args, **kwargs)

    def authenticate_client(self, request, *args, **kwargs):
        """
        Check if client exists and is authenticating itself as in rfc:`3.2.1`

        First we try to authenticate with HTTP Basic Auth, and that is the PREFERRED
        authentication method.
        Whether this fails we support including the client credentials in the request-body,
        but this method is NOT RECOMMENDED and SHOULD be limited to clients unable to
        directly utilize the HTTP Basic authentication scheme.
        See rfc:`2.3.1` for more details.

        A request carrying an RFC 7523 JWT client assertion is authenticated by
        that assertion alone: per RFC 7521 section 4.2 there is deliberately no
        fallback to the secret-based methods when the assertion is invalid.
        """
        if self._presents_client_assertion(request):
            return self._authenticate_client_assertion(request)

        authenticated = self._authenticate_basic_auth(request)

        if not authenticated:
            authenticated = self._authenticate_request_body(request)

        return authenticated

    @staticmethod
    def _presents_client_assertion(request):
        """True when the request carries either RFC 7523 assertion parameter,
        even with an empty value (oauthlib maps absent parameters to None)."""
        return (
            getattr(request, "client_assertion", None) is not None
            or getattr(request, "client_assertion_type", None) is not None
        )

    def _authenticate_client_assertion(self, request):
        """
        Authenticate a client presenting an RFC 7523 JWT client assertion
        (private_key_jwt / client_secret_jwt).

        Not related to the ``get_jwt_bearer_token`` / ``validate_jwt_bearer_token``
        methods below: despite the similar names, those are oauthlib's OpenID
        hooks treating the OIDC id_token as a bearer token, not RFC 7523.
        """
        return client_assertions.authenticate_client_assertion(request, self._load_application)

    def authenticate_client_id(self, client_id, request, *args, **kwargs):
        """
        If we are here, the client did not authenticate itself as in rfc:`3.2.1` and we can
        proceed only if the client exists and is not of type "Confidential".
        """
        if self._load_application(client_id, request) is not None:
            return request.client.client_type != AbstractApplication.CLIENT_CONFIDENTIAL
        return False

    def confirm_redirect_uri(self, client_id, code, redirect_uri, client, *args, **kwargs):
        """
        Ensure the redirect_uri is listed in the Application instance redirect_uris field
        """
        grant = Grant.objects.get(code=code, application=client)
        return grant.redirect_uri_allowed(redirect_uri)

    def invalidate_authorization_code(self, client_id, code, request, *args, **kwargs):
        """
        Remove the temporary grant used to swap the authorization token.

        :raises: InvalidGrantError if the grant does not exist.
        """
        deleted_grant_count, _ = Grant.objects.filter(code=code, application=request.client).delete()
        if not deleted_grant_count:
            raise errors.InvalidGrantError(request=request)

    def validate_client_id(self, client_id, request, *args, **kwargs):
        """
        Ensure an Application exists with given client_id.
        If it exists, it's assigned to request.client.
        """
        return self._load_application(client_id, request) is not None

    def get_default_redirect_uri(self, client_id, request, *args, **kwargs):
        return request.client.default_redirect_uri

    def get_or_create_user_from_content(self, content):
        """
        An optional layer to define where to store the profile in `UserModel` or a separate model.
        For example `UserOAuth`, where `user = models.OneToOneField(UserModel)` .

        The function is called after checking that username is in the content.

        Returns an UserModel instance;
        """
        user, _ = UserModel.objects.get_or_create(**{UserModel.USERNAME_FIELD: content["username"]})
        return user

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        try:
            grant = Grant.objects.get(code=code, application=client)
            if not grant.is_expired():
                request.scopes = grant.scope.split(" ")
                request.user = grant.user
                if grant.nonce:
                    request.nonce = grant.nonce
                # Assigned even when empty, so a client-sent "acr" parameter, which
                # oauthlib would otherwise expose as request.acr, is never used.
                request.acr = grant.acr or None
                if grant.claims:
                    request.claims = json.loads(grant.claims)
                return True
            return False

        except Grant.DoesNotExist:
            return False

    def validate_grant_type(self, client_id, grant_type, client, request, *args, **kwargs):
        """
        Validate both grant_type is a valid string and grant_type is allowed for current workflow
        """
        assert grant_type in GRANT_TYPE_MAPPING  # mapping misconfiguration
        allowed = request.client.allows_grant_type(*GRANT_TYPE_MAPPING[grant_type])
        # RFC 9700 §2.4: the resource owner password credentials grant MUST NOT be
        # used. The gate is only consulted (and thus only warns) when the client is
        # otherwise allowed to use the grant, so requests that are rejected anyway
        # don't emit the deprecation warning.
        if (
            allowed
            and grant_type == "password"
            and bcp_compliant(
                "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT",
                "The OAuth 2.0 resource owner password credentials grant",
            )
        ):
            return False
        return allowed

    # oauthlib's ``DeviceCodeGrant.DEVICE_CODE_AUTHORIZED`` (4.0.1 and later), the status
    # the grant expects back from ``validate_device_code`` for an approved device code; the
    # fallback keeps the attribute on oauthlib 4.0.0, which never calls the hook. The other
    # statuses are the RFC 8628 section 3.5 error codes ``device_grant_error()`` maps to.
    DEVICE_CODE_AUTHORIZED = getattr(DeviceCodeGrant, "DEVICE_CODE_AUTHORIZED", "authorized")

    def validate_device_code(
        self, client_id: str, code: str, request: OauthlibRequest, *args, **kwargs
    ) -> str | None:
        """
        Report where the device grant behind ``code`` is in the RFC 8628 section 3.5 process.

        oauthlib (4.0.1 and later) calls this from the device code grant's token request,
        after the client is authenticated and before the scopes are validated, and turns
        the result into the token response: ``authorization_pending``, ``access_denied``
        and ``expired_token`` are answered as those errors, ``None`` (an unknown
        ``device_code``, one issued to another client, or one already redeemed for a token)
        as ``invalid_grant``. For an authorized grant, ``request.user`` and
        ``request.scopes`` are set from the grant so the token is issued to the user who
        approved the device, with the scopes stored when the device authorization was
        requested (section 3.4 sends no ``scope``). The grant is consumed when the token is
        saved (``save_bearer_token``), not here, so a request that fails a later check does
        not spend the code.
        """
        device_grant_model = get_device_grant_model()
        try:
            device = device_grant_model.objects.get(device_code=code, client_id=client_id)
        except device_grant_model.DoesNotExist:
            log.debug("Failed device code validation: no device grant for client %s", client_id)
            return None

        error_class = device_grant_error(device)
        if error_class is not None:
            if issubclass(error_class, errors.InvalidGrantError):
                # oauthlib maps only the RFC 8628 polling errors by name and warns about any
                # other status string; ``None`` is its documented "invalid device_code" return.
                log.debug("Failed device code validation: device code already used")
                return None
            return error_class.error
        if device.status != device.AUTHORIZED:
            log.debug("Failed device code validation: unexpected status %r", device.status)
            return None

        request.user = device.user
        # The grant's scopes are what the user approved, so they replace a ``scope``
        # parameter the device may have sent with the poll (RFC 8628 section 3.4 defines
        # none). oauthlib takes an empty ``request.scopes`` for an absent one and falls back
        # to ``request.scope`` and then ``get_default_scopes()``, so both answer with the
        # grant's own (empty) scopes as well.
        request.scope = device.scope or None
        request.scopes = device.scope.split() if device.scope else []
        request.device_grant = device
        return self.DEVICE_CODE_AUTHORIZED

    def validate_jwt_bearer_assertion(self, request):
        """
        Validate an RFC 7523 §2.1 JWT bearer grant ``assertion``.

        Not to be confused with :meth:`validate_jwt_bearer_token`, which is an
        oauthlib OpenID hook for using an ``id_token`` as a bearer token; nor with
        :mod:`oauth2_provider.authorization_server.client_assertions`, which
        handles RFC 7523 §2.2 JWT *client authentication*. This is the
        *authorization grant*.

        Verifies the assertion's signature against the issuer's keys, checks the
        RFC 7523 §3 registered claims, guards against ``jti`` replay, and resolves
        the ``sub`` claim to a Django user. On success ``request.user`` is set and
        ``True`` is returned; on failure an oauthlib ``OAuth2Error`` is raised
        (which the grant renders as the token error response).
        """
        assertion = getattr(request, "assertion", None)
        if not assertion:
            raise errors.InvalidGrantError(description="Missing assertion.", request=request)

        leeway = oauth2_settings.CLIENT_ASSERTION_LEEWAY
        try:
            unverified = rfc7523.peek_unverified_claims(assertion)
            issuer = unverified.get("iss")
            keys = self.get_jwt_bearer_assertion_keys(issuer, request)
            claims = rfc7523.verify_assertion(
                assertion, keys, allowed_algs=self.get_jwt_bearer_allowed_algorithms(request)
            )
            rfc7523.validate_assertion_claims(
                claims,
                expected_audiences=self.get_jwt_bearer_audiences(request),
                require_jti=oauth2_settings.JWT_BEARER_REQUIRE_JTI,
                leeway=leeway,
                max_lifetime=oauth2_settings.JWT_BEARER_MAX_ASSERTION_LIFETIME_SECONDS,
            )
            if claims.get("jti"):
                rfc7523.check_and_record_jti(claims["iss"], claims["jti"], int(claims["exp"]), leeway=leeway)
        except rfc7523.JWTBearerAssertionError as exc:
            if exc.error == "invalid_client":
                raise errors.InvalidClientError(description=exc.description, request=request) from exc
            raise errors.InvalidGrantError(description=exc.description, request=request) from exc

        user = self.resolve_jwt_bearer_subject(claims, request.client, request)
        if user is None:
            raise errors.InvalidGrantError(
                description="Assertion subject could not be resolved to a user.", request=request
            )
        request.user = user
        return True

    def get_jwt_bearer_assertion_keys(self, issuer, request):
        """
        Return the ``jwk.JWKSet`` trusted to sign assertions from *issuer*.

        Resolution order: a client-issued assertion (``iss`` equal to the
        authenticated client's ``client_id``) is verified with that Application's
        registered keys (``client_jwks`` / ``client_jwks_uri``); otherwise *issuer*
        must be listed in ``JWT_BEARER_TRUSTED_ISSUERS``. Unknown issuers are
        rejected.
        """
        client = request.client
        if client is not None and issuer and issuer == client.client_id:
            keys = rfc7523.load_application_keys(client)
            if keys is not None:
                return keys
        trusted = oauth2_settings.JWT_BEARER_TRUSTED_ISSUERS or {}
        if issuer in trusted:
            return rfc7523.load_issuer_keys(trusted[issuer])
        raise rfc7523.JWTBearerAssertionError("invalid_grant", "assertion issuer is not trusted")

    def get_jwt_bearer_allowed_algorithms(self, request):
        """Signature algorithms accepted for JWT bearer assertions."""
        return rfc7523.DEFAULT_ALLOWED_ALGS

    def get_jwt_bearer_audiences(self, request):
        """
        Return the set of ``aud`` values this server accepts in an assertion.

        RFC 7523 §3 requires the assertion audience to identify the authorization
        server. The set is the configured ``JWT_BEARER_AUDIENCES`` plus the OIDC
        issuer (when set) and a best-effort derivation of the token endpoint URL
        from the request. Deployments behind a TLS-terminating proxy should set
        ``JWT_BEARER_AUDIENCES`` explicitly.
        """
        audiences = set(oauth2_settings.JWT_BEARER_AUDIENCES or [])
        if oauth2_settings.OIDC_ISS_ENDPOINT:
            audiences.add(oauth2_settings.OIDC_ISS_ENDPOINT)
        try:
            http_request = self.build_http_request(request)
            audiences.add(http_request.build_absolute_uri(http_request.path))
        except Exception:  # noqa: BLE001 - audience derivation is best-effort
            pass
        return audiences

    def resolve_jwt_bearer_subject(self, claims, client, request):
        """Map the assertion ``sub`` to a Django user via ``JWT_BEARER_SUBJECT_RESOLVER``."""
        resolver = oauth2_settings.JWT_BEARER_SUBJECT_RESOLVER
        return resolver(claims, client, request)

    def validate_response_type(self, client_id, response_type, client, request, *args, **kwargs):
        """
        We currently do not support the Authorization Endpoint Response Types registry as in
        rfc:`8.4`, so validate the response_type only if it matches "code" or "token"

        Also rejects a ``response_mode`` this server cannot honour: an unsupported mode
        (e.g. ``form_post``), or ``query`` for a response type that returns tokens in
        the front channel (OAuth 2.0 Multiple Response Type Encoding Practices §§2.1,
        3 and 5). OpenID Connect Core 1.0 §3.1.2.6 requires an HTTP 400 without Error
        Response parameters, since the parameters cannot be returned in the requested
        mode, so the error is fatal and never redirected. oauthlib passes the
        parameters merged from every source (the query, a consent form, a pushed
        authorization request body).
        """
        response_mode = getattr(request, "response_mode", None)
        if response_mode and not response_mode_permitted(response_type, response_mode):
            raise errors.InvalidRequestFatalError(
                description="The requested response_mode is not supported for this response_type.",
                request=request,
            )
        if response_type == "code":
            return client.allows_grant_type(AbstractApplication.GRANT_AUTHORIZATION_CODE)
        elif response_type == "token":
            return self._validate_implicit_response_type(client)
        elif response_type == "id_token":
            return self._validate_implicit_response_type(client)
        elif response_type == "id_token token":
            return self._validate_implicit_response_type(client)
        elif response_type == "code id_token":
            return client.allows_grant_type(AbstractApplication.GRANT_OPENID_HYBRID)
        elif response_type == "code token":
            return client.allows_grant_type(AbstractApplication.GRANT_OPENID_HYBRID)
        elif response_type == "code id_token token":
            return client.allows_grant_type(AbstractApplication.GRANT_OPENID_HYBRID)
        else:
            return False

    def _validate_implicit_response_type(self, client):
        """
        Validate an implicit-grant response type (``token``/``id_token``).

        RFC 9700 §2.1.2 says the implicit grant MUST NOT be used. Gated by
        COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT: when the gate is enabled the
        response type is rejected even for applications registered for it.
        """
        if not client.allows_grant_type(AbstractApplication.GRANT_IMPLICIT):
            return False
        if bcp_compliant(
            "COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT",
            "The OAuth 2.0 implicit grant (response_type=token/id_token)",
        ):
            return False
        return True

    def validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
        """
        Ensure required scopes are permitted (as specified in the settings file)
        """
        available_scopes = get_scopes_backend().get_available_scopes(application=client, request=request)
        return set(scopes).issubset(set(available_scopes))

    def get_default_scopes(self, client_id, request, *args, **kwargs):
        """
        The scopes a request without ``scope`` gets. For a device code grant's token request
        they were fixed when the device authorization was requested and the user approved
        them, so the grant's scopes are returned (``request.device_grant`` is set by
        ``validate_device_code`` and the default ``OAUTH_PRE_TOKEN_VALIDATION`` validator):
        oauthlib asks here when ``request.scopes`` is empty, which an approved empty scope
        set is, and the token must not gain the scopes that are the default by then.
        """
        # vars(): oauthlib's Request answers getattr() for any form or query parameter,
        # so only the attribute this server set (not a ``device_grant=`` parameter) counts.
        device_grant = vars(request).get("device_grant")
        if device_grant is not None:
            return device_grant.scope.split() if device_grant.scope else []
        default_scopes = get_scopes_backend().get_default_scopes(application=request.client, request=request)
        return default_scopes

    def validate_redirect_uri(self, client_id, redirect_uri, request, *args, **kwargs):
        return request.client.redirect_uri_allowed(redirect_uri)

    def is_pkce_required(self, client_id, request):
        """
        Enables or disables PKCE verification.

        Uses the setting PKCE_REQUIRED, which can be either a bool or a callable that
        receives the client id and returns a bool.
        """
        if callable(oauth2_settings.PKCE_REQUIRED):
            return oauth2_settings.PKCE_REQUIRED(client_id)
        return oauth2_settings.PKCE_REQUIRED

    def get_code_challenge(self, code, request):
        grant = Grant.objects.get(code=code, application=request.client)
        return grant.code_challenge or None

    def get_code_challenge_method(self, code, request):
        grant = Grant.objects.get(code=code, application=request.client)
        return grant.code_challenge_method or None

    def save_authorization_code(self, client_id, code, request, *args, **kwargs):
        self._create_authorization_code(request, code)

    def get_authorization_code_scopes(self, client_id, code, redirect_uri, request):
        scopes = Grant.objects.filter(code=code).values_list("scope", flat=True).first()
        if scopes:
            return utils.scope_to_list(scopes)
        return []

    def rotate_refresh_token(self, request):
        """
        Checks if rotate refresh token is enabled
        """
        return oauth2_settings.ROTATE_REFRESH_TOKEN

    def save_bearer_token(self, token, request, *args, **kwargs):
        """
        Save access and refresh token.

        Override _save_bearer_token and not this function when adding custom logic
        for the storing of these token. This allows the transaction logic to be
        separate from the token handling.

        A device code grant's token spends its ``device_code``: the device grant is marked
        used in the same transaction, so a later poll with the code gets ``invalid_grant``.
        """
        # Use the AccessToken's database instead of making the assumption it is in 'default'.
        with transaction.atomic(using=router.db_for_write(AccessToken)):
            if request.grant_type == "urn:ietf:params:oauth:grant-type:device_code":
                self._consume_device_grant(request)
            return self._save_bearer_token(token, request, *args, **kwargs)

    def _consume_device_grant(self, request: OauthlibRequest) -> None:
        """
        Mark the device grant whose ``device_code`` the token request redeems as used.

        RFC 8628 section 3.5 concludes the device authorization session once the token is
        issued, and RFC 6749 section 4.1.2 makes an authorization code single-use; a device
        grant is consumed the same way, as ``invalidate_authorization_code`` does for a
        ``Grant``. Only a grant that is still authorized is consumed, in one conditional
        update, so of two polls racing for the same code exactly one gets a token.

        :raises: InvalidGrantError if the grant is no longer authorized, which also rolls
            back the token being saved.
        """
        device_grant_model = get_device_grant_model()
        consumed = device_grant_model.objects.filter(
            device_code=getattr(request, "device_code", None),
            client_id=request.client.client_id,
            status=device_grant_model.AUTHORIZED,
        ).update(status=device_grant_model.USED)
        if not consumed:
            log.debug("Device code grant token refused: the device grant is no longer authorized")
            raise errors.InvalidGrantError(request=request)

    def _validate_resource_uris(self, request, resources):
        """
        RFC 8707: Reject any resource that is not an absolute URI with a scheme
        and host (no userinfo or fragment). Note this is stricter than RFC 3986
        absolute-URI: authority-less forms such as URNs are rejected because the
        default prefix validator matches on (scheme, host, port, path).
        """
        for res in resources:
            if _parse_and_validate_uri(res) is None:
                raise errors.CustomOAuth2Error(
                    error="invalid_target",
                    description=(
                        f"The resource '{res}' is not a valid resource indicator: "
                        "it must be an absolute URI with a scheme and host."
                    ),
                    request=request,
                )

    def _check_and_set_request_resource(self, request):
        """
        Handle 'resource' parameter from token requests (RFC 8707).
        Normalizes request.resource to a list of URIs.

        request.resource will be set to one of:
        - [] (no resources)
        - List of URIs: ["https://api.example.com"] or ["https://a.com", "https://b.com"]
        """
        resource = getattr(request, "resource", None)

        # RFC 8707 allows repeating the ``resource`` parameter, but oauthlib
        # keeps only the last value when body parameters repeat. Recover the
        # full list from the decoded body.
        if isinstance(resource, str):
            body_values = [
                value for key, value in (getattr(request, "decoded_body", None) or []) if key == "resource"
            ]
            if len(body_values) > 1:
                resource = body_values

        if isinstance(resource, list):
            # Already a list, use as-is
            request.resource = resource or []
        elif resource and isinstance(resource, str) and resource.strip():
            # Single URI string from token endpoint POST
            request.resource = [resource]
        else:
            request.resource = []

        # RFC 8707: Validate that each resource is an absolute URI with scheme and host
        self._validate_resource_uris(request, request.resource)

        if request.grant_type == "authorization_code":
            # Handle grant resource narrowing
            grant = Grant.objects.filter(code=request.code, application=request.client).first()
            grant_resource = (grant.resource or []) if grant else []

            if request.resource and grant_resource:
                # Token request is narrowing the resource scope
                # Validate that requested resources are a subset of granted resources
                for res in request.resource:
                    if res not in grant_resource:
                        raise errors.CustomOAuth2Error(
                            error="invalid_target",
                            description=(
                                f"The requested resource '{res}' is not allowed. "
                                "Token request cannot escalate resource permissions beyond the "
                                "original authorization grant"
                            ),
                            request=request,
                        )
            elif grant_resource:
                # Inherited values may predate validation at the authorization
                # endpoint (e.g. rows written before upgrading) - validate them
                # before they end up on the issued token.
                self._validate_resource_uris(request, grant_resource)
                request.resource = grant_resource

        elif request.grant_type == "refresh_token":
            # Preserve resource from the refresh token
            refresh_token_instance = getattr(request, "refresh_token_instance", None)
            if refresh_token_instance and refresh_token_instance.resource:
                # If no resource specified in request, inherit from refresh token
                if not request.resource:
                    # Validate inherited values the same way as client-supplied ones.
                    self._validate_resource_uris(request, refresh_token_instance.resource)
                    request.resource = refresh_token_instance.resource
                # If resource specified, validate it's a subset of refresh token's resources
                elif request.resource != refresh_token_instance.resource:
                    refresh_list = refresh_token_instance.resource

                    for res in request.resource:
                        if res not in refresh_list:
                            raise errors.CustomOAuth2Error(
                                error="invalid_target",
                                description=(
                                    f"The requested resource '{res}' is not allowed. "
                                    "Token refresh cannot request resources beyond the "
                                    "original refresh token scope"
                                ),
                                request=request,
                            )

    def _save_bearer_token(self, token, request, *args, **kwargs):
        """
        Save access and refresh token.

        If refresh token is issued, remove or reuse old refresh token as in rfc:`6`.

        @see: https://rfc-editor.org/rfc/rfc6749.html#section-6
        """

        if "scope" not in token:
            raise FatalClientError("Failed to renew access token: missing scope")

        self._check_and_set_request_resource(request)

        # The token handler normally puts the lifetime it used in the token dict, so the
        # stored expiry and the ``expires_in`` the client is told agree. Fall back to
        # resolving ACCESS_TOKEN_EXPIRE_SECONDS ourselves for token dicts that omit it
        # (a custom server or token class); resolving it through the settings helper is
        # what makes a callable setting work on this path too.
        expires_in = token.get("expires_in")
        if expires_in is None:
            expires_in = oauth2_settings.access_token_expires_in(request)
        expires = timezone.now() + timedelta(seconds=expires_in)

        if request.grant_type == "client_credentials":
            request.user = None

        # This comes from OAuthLib:
        # https://github.com/idan/oauthlib/blob/1.0.3/oauthlib/oauth2/rfc6749/tokens.py#L267
        # Its value is either a new random code; or if we are reusing
        # refresh tokens, then it is the same value that the request passed in
        # (stored in `request.refresh_token`)
        refresh_token_code = token.get("refresh_token", None)

        if refresh_token_code:
            # an instance of `RefreshToken` that matches the old refresh code.
            # Set on the request in `validate_refresh_token`
            refresh_token_instance = getattr(request, "refresh_token_instance", None)

            # If we are to reuse tokens, and we can: do so
            if (
                not self.rotate_refresh_token(request)
                and isinstance(refresh_token_instance, RefreshToken)
                and refresh_token_instance.access_token
            ):
                access_token = AccessToken.objects.select_for_update().get(
                    pk=refresh_token_instance.access_token.pk
                )
                access_token.user = request.user
                access_token.scope = token["scope"]
                access_token.expires = expires
                self._set_token_value(access_token, token["access_token"])
                access_token.application = request.client
                access_token.resource = getattr(request, "resource", [])  # RFC 8707
                access_token.save()

            # else create fresh with access & refresh tokens
            else:
                # revoke existing tokens if possible to allow reuse of grant
                if isinstance(refresh_token_instance, RefreshToken):
                    # First, to ensure we don't have concurrency issues, we refresh the refresh token
                    # from the db while acquiring a lock on it
                    # We also put it in the "request cache"
                    refresh_token_instance = RefreshToken.objects.select_for_update().get(
                        pk=refresh_token_instance.pk
                    )
                    request.refresh_token_instance = refresh_token_instance

                    # Lock the previously issued access token too: a concurrent rotation
                    # may otherwise delete it (via ``AccessToken.revoke()``) between this
                    # lookup and re-issuing its refresh token below, which would turn the FK
                    # insert into an IntegrityError. Locking it holds it for this
                    # transaction; if it was already deleted, ``DoesNotExist`` is raised and
                    # we fall through to minting a fresh pair (its OneToOne
                    # ``source_refresh_token`` slot is then free). This only ever waits on the
                    # access token, never on the other request's refresh token, so it cannot
                    # deadlock with the concurrent rotation (#1687).
                    try:
                        previous_access_token = AccessToken.objects.select_for_update().get(
                            source_refresh_token=refresh_token_instance
                        )
                    except AccessToken.DoesNotExist:
                        previous_access_token = None
                    try:
                        refresh_token_instance.revoke()
                    except (AccessToken.DoesNotExist, RefreshToken.DoesNotExist):
                        pass
                    else:
                        setattr(request, "refresh_token_instance", None)
                else:
                    previous_access_token = None

                # If the refresh token has already been used to create an
                # access token (ie it's within the grace period), return that
                # access token
                if not previous_access_token:
                    access_token = self._create_access_token(
                        expires,
                        request,
                        token,
                        source_refresh_token=refresh_token_instance,
                    )

                    self._create_refresh_token(
                        request, refresh_token_code, access_token, refresh_token_instance
                    )
                else:
                    # make sure that the token data we're returning matches
                    # the existing token
                    existing_refresh_token = RefreshToken.objects.filter(
                        access_token=previous_access_token
                    ).first()
                    if existing_refresh_token is None:
                        # The refresh token bound to the previously issued access token was
                        # revoked/cleaned up (e.g. by ``clear_expired`` or a concurrent
                        # rotation) while the access token itself survived. Re-issue a
                        # refresh token for it instead of dereferencing ``None`` (#1687).
                        # Creating a fresh *access* token here would violate the OneToOne
                        # ``AccessToken.source_refresh_token`` constraint, since the surviving
                        # access token already occupies that relation.
                        existing_refresh_token = self._create_refresh_token(
                            request, refresh_token_code, previous_access_token, refresh_token_instance
                        )
                    token["access_token"] = previous_access_token.token
                    token["refresh_token"] = existing_refresh_token.token
                    token["scope"] = previous_access_token.scope

        # No refresh token should be created, just access token
        else:
            self._create_access_token(expires, request, token)

    def _set_token_value(
        self, token_instance: AbstractAccessToken | AbstractRefreshToken, raw_token: str
    ) -> None:
        """
        Assign the raw token to a token instance, honouring RFC 9700 token storage.

        See :func:`oauth2_provider.models.set_token_value`.
        """
        set_token_value(token_instance, raw_token)

    def _create_access_token(self, expires, request, token, source_refresh_token=None):
        id_token = token.get("id_token", None)
        if id_token:
            id_token = self._load_id_token(id_token)
        access_token = AccessToken(
            user=request.user,
            scope=token["scope"],
            expires=expires,
            id_token=id_token,
            application=request.client,
            source_refresh_token=source_refresh_token,
            resource=getattr(request, "resource", []),  # RFC 8707
            claims=self._claims_request_to_store(request),  # OIDC Core 5.5
        )
        self._set_token_value(access_token, token["access_token"])
        access_token.save()
        return access_token

    def _claims_request_to_store(self, request: OauthlibRequest) -> dict:
        """
        The claims request (OIDC Core 5.5) to keep on an access token, so the
        UserInfo endpoint and a refresh can honour it; empty unless
        ``OIDC_CLAIMS_PARAMETER_ENABLED`` is set.
        """
        if not oauth2_settings.OIDC_CLAIMS_PARAMETER_ENABLED:
            return {}
        return safe_normalize_claims_request(getattr(request, "claims", None))

    def _create_authorization_code(self, request, code, expires=None):
        if not expires:
            expires = timezone.now() + timedelta(seconds=oauth2_settings.AUTHORIZATION_CODE_EXPIRE_SECONDS)

        # RFC 9700 §2.1.1 / RFC 7636 §4.2: the "plain" PKCE code_challenge_method is
        # discouraged in favor of "S256". Gated by COMPLIANT_BCP_RFC9700_PKCE_METHOD.
        if request.code_challenge_method == "plain" and bcp_compliant(
            "COMPLIANT_BCP_RFC9700_PKCE_METHOD",
            'The PKCE "plain" code_challenge_method',
        ):
            raise errors.InvalidRequestError(
                description='Unsupported "plain" code_challenge_method; use "S256".',
                request=request,
            )

        # RFC 8707: Extract resource parameter
        resource = getattr(request, "resource", [])

        return Grant.objects.create(
            application=request.client,
            user=request.user,
            code=code["code"],
            expires=expires,
            redirect_uri=request.redirect_uri,
            scope=" ".join(request.scopes),
            code_challenge=request.code_challenge or "",
            code_challenge_method=request.code_challenge_method or "",
            nonce=request.nonce or "",
            acr=self._get_id_token_acr(request) or "",
            claims=json.dumps(request.claims or {}),
            resource=resource,
        )

    def _create_refresh_token(self, request, refresh_token_code, access_token, previous_refresh_token):
        if previous_refresh_token:
            token_family = previous_refresh_token.token_family
        else:
            token_family = uuid.uuid4()
        refresh_token = RefreshToken(
            user=request.user,
            application=request.client,
            access_token=access_token,
            token_family=token_family,
            resource=getattr(request, "resource", []),  # RFC 8707
        )
        self._set_token_value(refresh_token, refresh_token_code)
        try:
            refresh_token.save()
        except IntegrityError as exc:
            # The row collided with one already stored -- in practice on the unique
            # ``token_checksum``, since rotation always mints a fresh value and a
            # non-rotating refresh leaves the existing row in place, so a duplicate points
            # at a REFRESH_TOKEN_GENERATOR that returns predictable or repeated values.
            # (The one-to-one ``access_token`` can also collide, if a concurrent rotation
            # claimed it between the lookup in ``_save_bearer_token`` and this insert.)
            #
            # Either way the grant cannot be completed, so fail it rather than letting the
            # IntegrityError surface as a 500: it propagates out of ``save_bearer_token``'s
            # atomic block, rolling it back, and ``OAuthLibCore.create_token_response``
            # renders it as an error response. Nothing is queried in between -- on
            # PostgreSQL the transaction is already poisoned and any query would raise
            # TransactionManagementError -- so the cause is reported, not narrowed.
            log.error(
                "Refusing to issue a refresh token: it collides with a token already "
                "stored (%s). If this recurs, check that REFRESH_TOKEN_GENERATOR returns "
                "unpredictable, unique values.",
                exc,
            )
            raise errors.InvalidGrantError(request=request) from exc
        return refresh_token

    def revoke_token(self, token, token_type_hint, request, *args, **kwargs):
        """
        Revoke an access or refresh token.

        :param token: The token string.
        :param token_type_hint: access_token or refresh_token.
        :param request: The HTTP Request (oauthlib.common.Request)
        """
        if token_type_hint not in ["access_token", "refresh_token"]:
            token_type_hint = None

        token_types = {
            "access_token": AccessToken,
            "refresh_token": RefreshToken,
        }

        token_checksum = hashlib.sha256(token.encode("utf-8")).hexdigest()
        token_type = token_types.get(token_type_hint, AccessToken)

        # RFC 7009 section 2.1: the authorization server "verifies whether the token was
        # issued to the client making the revocation request." A client must not be able
        # to revoke another client's tokens, so the lookup is scoped to the authenticated
        # client (request.client). Filtering by application in the queryset means a
        # same-checksum token belonging to a different client is treated like an unknown
        # token -- the search still falls back to the other token type, and the endpoint
        # returns 200 (RFC 7009 section 2.2) without disclosing whether the token exists.
        # Bail out when the request is not tied to a stored application so a NULL
        # application filter can never match unrelated tokens.
        application_pk = getattr(request.client, "pk", None)
        if application_pk is None:
            return

        # ``token_checksum`` is unique on both token models, so this matches at most one row.
        lookup = {"token_checksum": token_checksum, "application_id": application_pk}
        tokens = list(token_type.objects.filter(**lookup))
        if not tokens:
            for other_type in [_t for _t in token_types.values() if _t != token_type]:
                tokens.extend(other_type.objects.filter(**lookup))
        for t in tokens:
            if isinstance(t, AccessToken):
                # RFC 7009 section 2.1: revoking an access token MAY also revoke the bound
                # refresh token. We do -- otherwise deleting the access token alone leaves the
                # refresh token an active orphan (``RefreshToken.access_token`` is SET_NULL) that
                # can immediately re-mint an access token, defeating the revocation. ``revoke_access_token``
                # is the shared path used here, by ``AuthorizedTokenDeleteView``, and by the admin.
                revoke_access_token(t)
            else:
                t.revoke()

    def build_http_request(self, request: OauthlibRequest) -> HttpRequest:
        """
        Build a Django ``HttpRequest`` from the oauthlib ``Request`` for Django's
        ``authenticate()``. Override to pass extra attributes to your auth backends.
        """
        http_request = HttpRequest()
        http_request.path = request.uri
        http_request.method = request.http_method
        getattr(http_request, request.http_method).update(dict(request.decoded_body))
        http_request.META = request.headers
        return http_request

    def validate_user(self, username, password, client, request, *args, **kwargs):
        """
        Check username and password correspond to a valid and active User
        """
        # Passing the optional HttpRequest adds compatibility for backends
        # which depend on its presence.
        http_request = self.build_http_request(request)
        u = None
        try:
            u = authenticate(http_request, username=username, password=password)
        except ValueError:
            # Some database backends (e.g. PostgreSQL via psycopg2)
            # raise ValueError instead of executing the underlying
            # user lookup query at all when username contains a NUL/0x00
            # byte, rather than the usual "no matching user" outcome
            # authenticate() otherwise returns as None. No legitimate
            # username can contain a NUL byte, so treat it the same way:
            # authentication simply failed, rather than letting it
            # propagate into a 500 error. Any other ValueError (e.g.
            # raised by a custom authentication backend for an unrelated
            # reason) is re-raised so genuine errors are not silently
            # masked. See GH #1006.
            if "\x00" not in username:
                raise
        if u is not None and u.is_active:
            request.user = u
            return True
        return False

    def get_original_scopes(self, refresh_token, request, *args, **kwargs):
        # Avoid second query for RefreshToken since this method is invoked *after*
        # validate_refresh_token.
        rt = request.refresh_token_instance
        if not rt.access_token_id:
            try:
                return AccessToken.objects.get(source_refresh_token_id=rt.pk).scope
            except AccessToken.DoesNotExist:
                return []
        return rt.access_token.scope

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        """
        Check refresh_token exists and refers to the right client.
        Also attach User instance to the request object
        """

        token_checksum = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        rt = RefreshToken.objects.filter(token_checksum=token_checksum).select_related("access_token").first()

        if not rt:
            return False

        if rt.revoked is not None:
            grace_expired = rt.revoked <= timezone.now() - timedelta(
                seconds=oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS
            )
            # The grace window exists only to shield the *immediately preceding* refresh
            # token -- a client that retried because it did not receive the rotated
            # response. Rotation records that supersession in the same ``revoked`` column
            # as a deliberate revocation (the RFC 7009 /revoke/ endpoint, the admin,
            # RP-initiated logout, ``revoke_access_token``), so the two are told apart by
            # whether this token was ever consumed to mint a successor access token.
            #
            # A token that was repudiated rather than superseded was never consumed, and
            # must never be honored again: "the invalidation takes place immediately, and
            # the token cannot be used again after the revocation" (RFC 7009 section 2.1).
            # The same test also rejects a token replayed several generations down a
            # rotated chain, whose access token a later rotation has since revoked
            # (deleted) -- honoring that would defeat reuse protection (#1617).
            superseded = AccessToken.objects.filter(source_refresh_token=rt).exists()
            if grace_expired or not superseded:
                if oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION and rt.token_family:
                    # Set-based, not row by row: a family grows by one row per refresh
                    # and a client on a retry timer replays the stale token, so a per-row
                    # sweep cost a locking SELECT per token in the family, every time
                    # (#1809).
                    RefreshToken.revoke_family(rt.token_family)
                return False

        # Enforce REFRESH_TOKEN_EXPIRE_SECONDS at validation time. Historically the setting
        # only governed clear_expired() cleanup, so a refresh token past its configured
        # lifetime was still accepted until a sweep happened to remove it -- or forever, if
        # cleartokens never ran (#746). A live, actively-used refresh token is always paired
        # with an access token (rotation mints the pair together; non-rotating reuse keeps
        # it and bumps its ``expires``), so the expiry slides with the access token: the
        # token is dead REFRESH_TOKEN_EXPIRE_SECONDS after its access token expires. A
        # non-revoked token with no access token is an orphan from an out-of-band access
        # token deletion -- there is nothing left to refresh against, so reject it.
        if rt.revoked is None:
            if rt.access_token is None:
                return False
            # refresh_token_expire_timedelta() returns None when age expiry is disabled and
            # raises ImproperlyConfigured on a bad type, exactly as clear_expired does, so a
            # misconfiguration fails the same way here instead of raising an opaque TypeError.
            expire_delta = refresh_token_expire_timedelta()
            # ``<=`` so the deadline itself counts as expired, matching AccessToken.is_expired()
            # (``now >= expires``).
            if expire_delta and rt.access_token.expires + expire_delta <= timezone.now():
                return False

        if oauth2_settings.OIDC_CLAIMS_PARAMETER_ENABLED:
            # Carry the claims request (OIDC Core 5.5) into the refreshed tokens. Within
            # the rotation grace window the paired access token is gone, so read it from
            # the access token this refresh token already minted.
            source = rt.access_token or AccessToken.objects.filter(source_refresh_token=rt).first()
            request.claims = source.claims if source is not None else {}

        request.user = rt.user
        # Use the raw token presented in the request, not rt.token: under hashed-at-rest
        # storage (COMPLIANT_BCP_RFC9700_TOKEN_STORAGE=True) the stored
        # column is blank, and oauthlib reuses request.refresh_token when rotation is off.
        request.refresh_token = refresh_token
        # Temporary store RefreshToken instance to be reused by get_original_scopes and save_bearer_token.
        request.refresh_token_instance = rt

        return rt.application == client

    def _save_id_token(self, jti, request, expires, *args, **kwargs):
        scopes = request.scope or " ".join(request.scopes)

        id_token = IDToken.objects.create(
            user=request.user,
            scope=scopes,
            expires=expires,
            jti=jti,
            application=request.client,
        )
        return id_token

    @classmethod
    def _get_additional_claims_is_request_agnostic(cls):
        return len(inspect.signature(cls.get_additional_claims).parameters) == 1

    def get_jwt_bearer_token(self, token, token_handler, request):
        # Despite the name, this is oauthlib's OpenID hook for issuing the OIDC
        # id_token as a bearer token — not the RFC 7523 jwt-bearer grant (which
        # is unimplemented) and unrelated to RFC 7523 client assertions (see
        # _authenticate_client_assertion).
        return self.get_id_token(token, token_handler, request)

    def get_claim_dict(self, request):
        if self._get_additional_claims_is_request_agnostic():
            claims = {"sub": lambda r: str(r.user.pk)}
        else:
            claims = {"sub": str(request.user.pk)}

        # https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
        if self._get_additional_claims_is_request_agnostic():
            add = self.get_additional_claims()
        else:
            add = self.get_additional_claims(request)
        claims.update(add)

        return claims

    def get_discovery_claims(self, request):
        claims = ["sub"]
        if self._get_additional_claims_is_request_agnostic():
            claims += list(self.get_claim_dict(request).keys())
        return claims

    def _get_claim_dict_once(self, request: OauthlibRequest) -> dict:
        """``get_claim_dict(request)``, computed once per request, so that the scope
        claims, the claims parameter and the sub check share one call (and one call
        of a request-aware ``get_additional_claims``)."""
        stored = vars(request)
        if "_oidc_claim_dict" not in stored:
            request._oidc_claim_dict = self.get_claim_dict(request)
        return request._oidc_claim_dict

    def get_oidc_claims(self, token, token_handler, request):
        data = self._get_claim_dict_once(request)
        claims = {}

        for k, v in data.items():
            if not self.oidc_claim_scope or self.oidc_claim_scope.get(k) in request.scopes:
                claims[k] = v(request) if callable(v) else v
        return claims

    def get_requested_claims(self, request: OauthlibRequest, target: str) -> dict:
        """
        Return the individual claims requested through the ``claims`` parameter
        (OIDC Core 5.5) for ``target``, ``"id_token"`` or ``"userinfo"``: a mapping
        of claim name to its individual claim request (``None`` or a dict with
        ``essential``, ``value`` or ``values``).

        These claims are added to the scope-derived ones, limited to those
        ``get_claim_dict()`` can supply. Override this to narrow what a client may
        request, for example per application or per user. Returns an empty mapping
        unless ``OIDC_CLAIMS_PARAMETER_ENABLED`` is set.
        """
        if not oauth2_settings.OIDC_CLAIMS_PARAMETER_ENABLED:
            return {}
        return safe_normalize_claims_request(getattr(request, "claims", None)).get(target, {})

    def _add_requested_claims(self, claims: dict, request: OauthlibRequest, target: str) -> dict:
        """
        Add the claims requested for ``target`` through the ``claims`` parameter
        to ``claims``, then leave out any whose value does not match a requested
        ``value`` or ``values`` (OIDC Core 5.5.1). ``sub`` is never left out: a
        mismatch on it fails the authorization instead (``validate_user_match``).
        Neither is ``acr``, which ``get_acr()`` reports: when a requested value
        cannot be provided, the session's current ``acr`` is returned (5.5.1.1).
        """
        requested = self.get_requested_claims(request, target)
        if not requested:
            return claims

        data = self._get_claim_dict_once(request)
        for name in requested:
            if name in data and name not in claims:
                value = data[name]
                claims[name] = value(request) if callable(value) else value

        for name, spec in requested.items():
            if name not in ("sub", "acr") and name in claims and not claim_value_matches(claims[name], spec):
                del claims[name]
        return claims

    def _id_token_includes_scope_claims(self, token: dict | None, request: OauthlibRequest) -> bool:
        """
        Whether the ``profile``/``email``/``address``/``phone`` scope claims belong
        in the ID Token for this request.

        OIDC Core §5.4: they are returned from the UserInfo endpoint when the
        response type issues an access token, and in the ID Token only when none is
        issued, i.e. for ``response_type=id_token`` at the authorization endpoint.

        ``response_type`` alone is not trusted: oauthlib keeps any parameter a client
        sends, so a token request (code exchange, refresh) can carry
        ``response_type=id_token`` while still issuing an access token. The decision
        therefore also requires an authorization-endpoint request (no ``grant_type``)
        whose response carries no access token.
        """
        if not oauth2_settings.OIDC_COMPLIANT_SCOPE_CLAIMS:
            return True
        return (
            request.grant_type is None
            and set((request.response_type or "").split()) == {"id_token"}
            and "access_token" not in (token or {})
        )

    def get_id_token_dictionary(
        self, token: dict | None, token_handler, request: OauthlibRequest
    ) -> tuple[dict, datetime]:
        """
        Get the claims to put in the ID Token.

        These claims are in addition to the claims automatically added by
        ``oauthlib`` - aud, iat, nonce, at_hash, c_hash.

        This function adds in iss, exp and auth_time, plus any claims added from
        calling ``get_oidc_claims()``, and acr when ``get_acr()`` reports one.
        With ``OIDC_COMPLIANT_SCOPE_CLAIMS`` enabled, the claims of
        ``oidc_userinfo_only_scopes`` are left out unless no access token is
        issued (OIDC Core §5.4). With ``OIDC_CLAIMS_PARAMETER_ENABLED``, the
        claims requested for the ID Token through the ``claims`` parameter are
        added (OIDC Core §5.5).
        """
        claims = self.get_oidc_claims(token, token_handler, request)

        if not self._id_token_includes_scope_claims(token, request):
            # Fall back to the standard mapping when scope gating is disabled
            # (oidc_claim_scope = None) so standard claims are still recognised.
            claim_scope = self.oidc_claim_scope or OAuth2Validator.oidc_claim_scope
            claims = {
                k: v for k, v in claims.items() if claim_scope.get(k) not in self.oidc_userinfo_only_scopes
            }

        acr = self._get_id_token_acr(request)
        if acr:
            claims["acr"] = acr

        claims = self._add_requested_claims(claims, request, "id_token")

        expiration_time = timezone.now() + timedelta(seconds=oauth2_settings.ID_TOKEN_EXPIRE_SECONDS)

        auth_time = request.user.last_login
        if auth_time is None:
            auth_time = timezone.now()

        # RFC 7519 numeric dates are seconds since epoch in UTC.
        # For USE_TZ=False, naive datetimes represent local wall-clock time.
        # For USE_TZ=True, legacy naive values are interpreted as UTC.
        if timezone.is_naive(auth_time):
            if settings.USE_TZ:
                auth_time = auth_time.replace(tzinfo=datetime_timezone.utc)
            else:
                auth_time = make_aware(auth_time, timezone=timezone.get_default_timezone())

        auth_time = auth_time.astimezone(datetime_timezone.utc)

        # Required ID Token claims
        claims.update(
            **{
                "iss": self.get_oidc_issuer_endpoint(request),
                "exp": int(dateformat.format(expiration_time, "U")),
                "auth_time": int(auth_time.timestamp()),
                "jti": str(uuid.uuid4()),
            }
        )

        return claims, expiration_time

    def get_acr(self, request: OauthlibRequest) -> str | None:
        """
        Return the Authentication Context Class Reference that the End-User's
        authentication satisfied, for the ``acr`` claim of the ID Token (OpenID
        Connect Core 1.0 section 2), or ``None`` to leave the claim out.

        Called at the authorization endpoint for an OpenID Connect request, after
        the End-User authenticated, so ``request.user`` is the user of the
        current session. The value is stored with an authorization code and
        reused for the ID Token issued when the code is exchanged. ID Tokens
        issued on a refresh token carry no ``acr``.

        ``request.acr_values`` is the space-separated ``acr_values`` of the
        authentication request, or ``None`` (section 3.1.2.1). With
        ``OIDC_CLAIMS_PARAMETER_ENABLED``, an ``acr`` requested through the
        ``claims`` parameter is ``self.get_requested_claims(request,
        "id_token").get("acr")`` (section 5.5.1.1). Both state the client's
        preference only: return a value only if the authentication actually met
        it, and return it whether or not the client asked for one.

        The default knows nothing about how the End-User authenticated and
        returns ``None``.
        """
        return None

    def _get_id_token_acr(self, request: OauthlibRequest) -> str | None:
        """
        The ``acr`` claim for an ID Token issued in response to *request*.

        At the authorization endpoint it comes from ``get_acr()``, called once
        per OpenID Connect request (a hybrid response stores it with the code
        and also puts it in the ID Token it issues). At code exchange it is the
        value ``validate_code()`` restored from the grant. Any other token
        request gets none.

        oauthlib exposes every request parameter as an attribute of the request,
        so neither the value nor the endpoint is taken from what the client sent
        (``acr``, ``grant_type``): only attributes set on the request itself are
        read. oauthlib's token endpoint always sets ``extra_credentials``.
        """
        stored = vars(request)
        if "acr" in stored:
            return stored["acr"]
        if "extra_credentials" in stored:
            return None
        if not oauth2_settings.OIDC_ENABLED or "openid" not in (request.scopes or ()):
            return None
        request.acr = self.get_acr(request) or None
        return request.acr

    def get_oidc_issuer_endpoint(self, request):
        return oauth2_settings.oidc_issuer(request)

    def finalize_id_token(self, id_token, token, token_handler, request):
        claims, expiration_time = self.get_id_token_dictionary(token, token_handler, request)
        id_token.update(**claims)
        # Workaround for oauthlib bug #746
        # https://github.com/oauthlib/oauthlib/issues/746
        if "nonce" not in id_token and request.nonce:
            id_token["nonce"] = request.nonce

        header = {
            "typ": "JWT",
            "alg": request.client.algorithm,
        }
        # RS256 consumers expect a kid in the header for verifying the token
        if request.client.algorithm == AbstractApplication.RS256_ALGORITHM:
            header["kid"] = request.client.jwk_key.thumbprint()

        jwt_token = jwt.JWT(
            header=json.dumps(header, default=str),
            claims=json.dumps(id_token, default=str),
        )
        jwt_token.make_signed_token(request.client.jwk_key)
        # Use the IDToken's database instead of making the assumption it is in 'default'.
        with transaction.atomic(using=router.db_for_write(IDToken)):
            id_token = self._save_id_token(id_token["jti"], request, expiration_time)
        # this is needed by django rest framework
        request.access_token = id_token
        request.id_token = id_token
        return jwt_token.serialize()

    def validate_jwt_bearer_token(self, token, scopes, request):
        return self.validate_id_token(token, scopes, request)

    def validate_id_token(self, token, scopes, request):
        """
        When users try to access resources, check that provided id_token is valid
        """
        if not token:
            return False

        id_token = self._load_id_token(token)
        if not id_token:
            return False

        if not id_token.allow_scopes(scopes):
            return False

        request.client = id_token.application
        request.user = id_token.user
        request.scopes = scopes
        # this is needed by django rest framework
        request.access_token = id_token
        return True

    def _load_id_token(self, token: str) -> AbstractIDToken | None:
        key = _get_key_for_unverified_token(self, token)
        if not key:
            return None
        try:
            jwt_token = jwt.JWT(key=key, jwt=token)
            claims = json.loads(jwt_token.claims)
            # Every ID Token this OP issues has a jti. A verified JWT without one is
            # another JWT signed with the OP key, such as a signed UserInfo response.
            return IDToken.objects.get(jti=claims["jti"])
        except (JWException, JWTExpired, ValueError, KeyError, IDToken.DoesNotExist, ValidationError):
            # ValueError: `jwt.JWT` only reads the compact serialization.
            # ValidationError: `jti` is a UUID field, and a signed token may carry anything.
            return None

    def _get_key_for_token(self, token: str) -> jwk.JWK | None:
        """
        Peek at the unvalidated token to discover who it was issued for
        and then use that to load that application and its key.

        Fails closed: a token that cannot be parsed, whose claims or `aud` have the
        wrong shape, or whose application has no usable signing key, yields `None`
        so callers treat it as an invalid token. Nothing peeked here is trusted
        until the signature is verified.
        """
        claims = _peek_unverified_claims(token)
        if claims is None:
            return None
        audience = claims.get("aud")
        if not _is_usable_audience(audience):
            return None
        application = self._get_client_by_audience(audience)
        if not application:
            return None
        try:
            return application.jwk_key
        except (ImproperlyConfigured, JWException, ValueError, TypeError) as exc:
            # Without a key the token cannot be verified, so it is rejected either way.
            rs256 = application.algorithm == AbstractApplication.RS256_ALGORITHM
            if isinstance(exc, ImproperlyConfigured) and not rs256:
                # The application signs no ID Tokens (no algorithm, or an HS256 secret that
                # is empty or hashed), so no token naming it as `aud` can be one of ours.
                log.debug(
                    "Rejecting an ID Token for application %s, which signs none: %s",
                    application.client_id,
                    exc,
                )
            else:
                # OIDC_RSA_PRIVATE_KEY is unset (ImproperlyConfigured) or is not a usable key:
                # `jwk_from_pem` raises ValueError, TypeError for an encrypted key, or a
                # JWException. The server is misconfigured and rejects every RS256 ID Token.
                # Say so, or it looks like clients sending bad tokens.
                log.error(
                    "Rejecting an ID Token for application %s: its signing key could not be "
                    "loaded (%s). For RS256, check OIDC_RSA_PRIVATE_KEY.",
                    application.client_id,
                    exc,
                )
            return None

    def _get_client_by_audience(self, audience: str | list[str]) -> AbstractApplication | None:
        """
        Load a client by the aud claim in a JWT.
        aud may be multi-valued, if your provider makes it so.
        This function is separate to allow further customization.

        At most `_MAX_AUDIENCES` members are passed in: an `aud` listing more of them is
        refused before this is reached, since no ID Token this OP issues names that many
        applications, and the lookup it would become passes the database one bound parameter
        per member. An override that turns an `aud` into its own query inherits that limit.
        """
        if isinstance(audience, str):
            audience = [audience]
        return Application.objects.filter(client_id__in=audience).first()

    def validate_silent_login(self, request: OauthlibRequest) -> bool:
        """
        Whether a ``prompt=none`` OpenID Connect request may go on without a login
        page (OpenID Connect Core 1.0 section 3.1.2.1). Returning ``False`` answers
        it with ``login_required``.

        oauthlib asks this twice. The first call comes from
        ``validate_authorization_request()``, and its request carries no End-User
        then: ``request.user`` is ``None``. For an anonymous End-User, a request
        that still needs consent, and the pushed authorization request endpoint,
        it is the only call. The second comes from
        ``create_authorization_response()``, once ``AuthorizationView`` issues the
        response, with ``request.user`` set to the logged-in End-User. An override
        that decides per End-User should return ``True`` while ``request.user`` is
        ``None`` and decide on the second call.

        ``AuthorizationView`` checks that the End-User is logged in itself, so the
        default allows the request, where oauthlib's base class raises
        ``NotImplementedError``.
        """
        return True

    def validate_silent_authorization(self, request: OauthlibRequest) -> bool:
        """
        Whether a ``prompt=none`` OpenID Connect request may go on without a
        consent page (OpenID Connect Core 1.0 section 3.1.2.1). Returning ``False``
        answers it with ``consent_required``.

        oauthlib asks this after ``validate_silent_login()`` allows the request,
        on the same two calls: from ``validate_authorization_request()`` with
        ``request.user`` ``None``, and from ``create_authorization_response()``
        with ``request.user`` set to the logged-in End-User. An override that
        decides per End-User should return ``True`` on the first and decide on the
        second.

        ``AuthorizationView`` decides itself whether the End-User has to consent
        (``skip_authorization``, or an earlier grant that covers the request), so
        the default allows the request, where oauthlib's base class raises
        ``NotImplementedError``.
        """
        return True

    def validate_user_match(
        self, id_token_hint: str | None, scopes: list[str], claims: object, request: OauthlibRequest
    ) -> bool:
        # TODO: Fix to validate when necessary according
        # https://github.com/idan/oauthlib/blob/master/oauthlib/oauth2/rfc6749/request_validator.py#L556
        # http://openid.net/specs/openid-connect-core-1_0.html#AuthRequest id_token_hint section
        if not oauth2_settings.OIDC_CLAIMS_PARAMETER_ENABLED:
            return True

        # oauthlib calls this with the parsed claims parameter (OIDC Core 5.5) on every
        # OpenID authorization request, so it is validated, and normalized for storage,
        # here.
        request.claims = normalize_claims_request(claims, request)

        # OIDC Core 5.5: the userinfo member MUST be used with a response type that
        # issues an Access Token, so it can be honoured at the UserInfo endpoint.
        response_types = set((request.response_type or "").split())
        if request.claims.get("userinfo") and not response_types & {"code", "token"}:
            raise errors.InvalidRequestError(
                description="The 'userinfo' member of the claims parameter needs a response_type "
                "that issues an access token.",
                request=request,
            )

        # The rest needs the End-User, who is known once the request is being authorized
        # (consent POST, skipped consent, token issuance). oauthlib also exposes a
        # client-sent ``user`` parameter as request.user, so only a user set on the
        # request itself is trusted.
        if vars(request).get("user") is None:
            return True

        # The checks below decide whether the authentication succeeds, so they apply
        # to the claims request as the client sent it. After consent, the request
        # posted back may have dropped claims the End-User declined (partial consent);
        # the view verified it against the signed original, passed as claims_original.
        original = vars(request).get("claims_original")
        enforced = safe_normalize_claims_request(original) if original is not None else request.claims

        # OIDC Core 5.5.1: a sub requested with a value (or values) other than the
        # End-User's MUST cause the authentication to fail, for the ID Token or UserInfo.
        for member in ("id_token", "userinfo"):
            sub_request = enforced.get(member, {}).get("sub")
            if requests_claim_value(sub_request):
                # A validator that leaves sub out (see get_claim_dict) never matches.
                sub = self._get_claim_dict_once(request).get("sub")
                sub = sub(request) if callable(sub) else sub
                if sub is None or not claim_value_matches(sub, sub_request):
                    return False

        # OIDC Core 5.5.1.1: an essential acr requested with a value (or values) that
        # the End-User's authentication did not meet is a failed authentication, which
        # the unmet_authentication_requirements error code signals.
        acr_request = enforced.get("id_token", {}).get("acr")
        if requests_claim_value(acr_request) and acr_request.get("essential") is True:
            if not claim_value_matches(self._get_id_token_acr(request), acr_request):
                raise errors.CustomOAuth2Error(
                    error="unmet_authentication_requirements",
                    description="The authentication does not meet the requested essential acr.",
                    request=request,
                )
        return True

    def get_authorization_code_nonce(self, client_id, code, redirect_uri, request):
        """Extracts nonce from saved authorization code.
        If present in the Authentication Request, Authorization
        Servers MUST include a nonce Claim in the ID Token with the
        Claim Value being the nonce value sent in the Authentication
        Request. Authorization Servers SHOULD perform no other
        processing on nonce values used. The nonce value is a
        case-sensitive string.
        Only code param should be sufficient to retrieve grant code from
        any storage you are using. However, `client_id` and `redirect_uri`
        have been validated and can be used also.
        :param client_id: Unicode client identifier
        :param code: Unicode authorization code grant
        :param redirect_uri: Unicode absolute URI
        :return: Unicode nonce
        Method is used by:
            - Authorization Token Grant Dispatcher
        """
        nonce = Grant.objects.filter(code=code).values_list("nonce", flat=True).first()
        if nonce:
            return nonce

    def get_userinfo_claims(self, request: OauthlibRequest) -> dict:
        """
        Return the current user's claims for the UserInfo response, limited by
        the scopes granted to the access token, plus, with
        ``OIDC_CLAIMS_PARAMETER_ENABLED``, those requested for UserInfo through
        the ``claims`` parameter (OIDC Core §5.5).
        """
        if oauth2_settings.OIDC_CLAIMS_PARAMETER_ENABLED:
            # The claims request is the one the access token was issued for, never a
            # parameter sent to the UserInfo endpoint itself. Set before any claim is
            # computed, so get_additional_claims sees it too.
            request.claims = getattr(request.access_token, "claims", None) or {}
        claims = self.get_oidc_claims(request.access_token, None, request)
        return self._add_requested_claims(claims, request, "userinfo")

    # Registered JWT claims of a signed UserInfo response that only the OP sets.
    _USERINFO_JWT_OP_CLAIMS = frozenset({"exp", "nbf", "jti"})

    def finalize_userinfo_response(self, claims: dict, request: OauthlibRequest) -> dict | str:
        """
        Return the UserInfo response for *claims*: the claims themselves, sent as
        JSON, or a signed JWT, sent as ``application/jwt``.

        OpenID Connect Core 1.0 section 5.3.2: a client that registered
        ``userinfo_signed_response_alg`` receives the claims as a signed JWT,
        which carries ``iss`` and ``aud`` (the client_id) as well. ``iat`` is
        added too, and ``exp`` when ``OIDC_USERINFO_JWT_EXPIRE_SECONDS`` is set.
        These claims take precedence over user claims of the same name. ``exp``,
        ``nbf`` and ``jti`` user claims are left out: the OP alone decides the JWT's
        validity window, and ``jti`` is what tells an ID Token apart. The JWT
        is signed with the OpenID Provider's active ``OIDC_RSA_PRIVATE_KEY``,
        published in the JWKS, whatever algorithm the client's ID Tokens use.

        The claims are returned as JSON, with a warning in the log, when the client
        asked for signing but
        :func:`~oauth2_provider.authorization_server.oidc.server.signs_userinfo_for`
        refuses it: a stored value other than RS256, an application without OIDC
        support (no ID Token ``algorithm``), or signing unavailable on this server
        (see :func:`~oauth2_provider.authorization_server.oidc.server.userinfo_signing_available`;
        when this hook runs, that in practice means no ``OIDC_RSA_PRIVATE_KEY``).
        ``Application.clean()`` refuses all of them, so this only happens when the
        configuration changed afterwards or the row was saved without validation;
        registration responses then report JSON as well.
        """
        client = request.client
        if client is None or not client.userinfo_signed_response_alg:
            return claims
        if not signs_userinfo_for(client):
            log.warning(
                "UserInfo for client %r is returned unsigned: its userinfo_signed_response_alg %r "
                "cannot be honoured (see signs_userinfo_for).",
                client.client_id,
                client.userinfo_signed_response_alg,
            )
            return claims

        now = int(timezone.now().timestamp())
        # The validity window (exp, nbf) is the OP's to set, and jti is what tells an ID
        # Token apart from this JWT, which is signed with the same key and names the same
        # client in aud (see _load_id_token), so none of them comes from the user claims.
        payload = {
            **{name: value for name, value in claims.items() if name not in self._USERINFO_JWT_OP_CLAIMS},
            "iss": self.get_oidc_issuer_endpoint(request),
            "aud": client.client_id,
            "iat": now,
        }
        expire_seconds = oauth2_settings.OIDC_USERINFO_JWT_EXPIRE_SECONDS
        if expire_seconds is not None:
            payload["exp"] = now + coerce_expires_in(expire_seconds, "OIDC_USERINFO_JWT_EXPIRE_SECONDS")

        key = jwk_from_pem(oauth2_settings.OIDC_RSA_PRIVATE_KEY)
        header = {
            "typ": "JWT",
            "alg": AbstractApplication.RS256_ALGORITHM,
            "kid": key.thumbprint(),
        }
        jwt_token = jwt.JWT(
            header=json.dumps(header, default=str),
            claims=json.dumps(payload, default=str),
        )
        jwt_token.make_signed_token(key)
        return jwt_token.serialize()

    def get_additional_claims(self, request):
        return {}

    def is_origin_allowed(self, client_id, origin, request, *args, **kwargs):
        """Indicate if the given origin is allowed to access the token endpoint
        via Cross-Origin Resource Sharing (CORS).  CORS is used by browser-based
        clients, such as Single-Page Applications, to perform the Authorization
        Code Grant.

        Verifies if request's origin is within Application's allowed origins list.
        """
        return request.client.origin_allowed(origin)
