"""
Views implementing OAuth 2.0 Dynamic Client Registration Protocol.

RFC 7591 — POST /register/
RFC 7592 — GET/PUT/DELETE /register/{client_id}/
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone
from typing import Any

from django.contrib.auth.base_user import AbstractBaseUser
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators.csrf import csrf_exempt

from .._client_metadata import (
    ID_TOKEN_SIGNED_RESPONSE_ALG,
    SUPPORTED_ID_TOKEN_ALGS,
    UnsupportedClientMetadataError,
    id_token_signed_response_alg,
    id_token_signing_algorithm,
)
from ..compat import login_not_required
from ..models import (
    AbstractAccessToken,
    AbstractApplication,
    get_access_token_model,
    get_application_model,
    set_token_value,
)
from ..settings import oauth2_settings
from ..utils import parse_bearer_token


# RFC 7591 grant type name → DOT AbstractApplication constant
GRANT_TYPE_MAP = {
    "authorization_code": "authorization-code",
    "implicit": "implicit",
    "password": "password",
    "client_credentials": "client-credentials",
    "urn:ietf:params:oauth:grant-type:device_code": "urn:ietf:params:oauth:grant-type:device_code",
}

# Grant types that are handled automatically by DOT alongside authorization_code
IGNORED_GRANT_TYPES = {"refresh_token"}

# DOT grant types for which Application.clean() requires redirect_uris
REDIRECT_REQUIRED_GRANT_TYPES = {"authorization-code", "implicit"}


def _error_response(error, description, status=400):
    response = JsonResponse({"error": error, "error_description": description}, status=status)
    if status == 401:
        # RFC 6750 §3: 401 responses to requests to a Bearer-protected
        # resource must carry a WWW-Authenticate: Bearer challenge.
        if error == "invalid_token":
            response["WWW-Authenticate"] = 'Bearer error="invalid_token", error_description="{}"'.format(
                description
            )
        else:
            # No Bearer credentials were attempted; RFC 6750 §3.1 says the
            # challenge should not include an error code in that case.
            response["WWW-Authenticate"] = "Bearer"
    return response


def _check_permissions(request):
    """
    Run all DCR_REGISTRATION_PERMISSION_CLASSES; return True if all pass.

    Fails closed: an empty DCR_REGISTRATION_PERMISSION_CLASSES denies all
    registration. Open registration must be requested explicitly by
    configuring AllowAllDCRPermission.
    """
    permission_classes = oauth2_settings.DCR_REGISTRATION_PERMISSION_CLASSES
    if not permission_classes:
        return False
    for cls in permission_classes:
        instance = cls()
        if not instance.has_permission(request):
            return False
    return True


def _validation_error_description(exc):
    """
    Build an RFC 7591 error_description from a Django ValidationError.

    Uses only the validation messages, never the exception's repr, so no
    internal details can leak into the API response.
    """
    if hasattr(exc, "message_dict"):
        return "; ".join(
            "{}: {}".format(field, " ".join(messages)) for field, messages in exc.message_dict.items()
        )
    return "; ".join(exc.messages)


def _parse_metadata(body):
    """
    Parse JSON body and return (data_dict, error_response).

    Returns (None, JsonResponse) on parse failure, (dict, None) on success.
    """
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None, _error_response("invalid_client_metadata", "Request body must be valid JSON")
    if not isinstance(data, dict):
        return None, _error_response("invalid_client_metadata", "Request body must be a JSON object")
    return data, None


def _resolve_grant_type(grant_types):
    """
    Resolve RFC 7591 grant_types list to a single DOT grant type constant.

    Returns (dot_grant_type, error_response).
    """
    if not grant_types:
        return None, _error_response("invalid_client_metadata", "grant_types must not be empty")

    meaningful = [g for g in grant_types if g not in IGNORED_GRANT_TYPES]

    if not meaningful:
        # Only refresh_token (or empty after filtering) is invalid
        return None, _error_response(
            "invalid_client_metadata",
            "grant_types must contain at least one grant type other than refresh_token",
        )

    if len(meaningful) > 1:
        return None, _error_response(
            "invalid_client_metadata",
            "DOT only supports one grant type per application; "
            "multiple non-refresh_token grant types are not supported",
        )

    grant_type = meaningful[0]
    dot_grant = GRANT_TYPE_MAP.get(grant_type)
    if dot_grant is None:
        return None, _error_response(
            "invalid_client_metadata",
            f"Unsupported grant_type: {grant_type!r}",
        )
    return dot_grant, None


def _build_application_kwargs(
    data: dict[str, Any], *, current_algorithm: str = ""
) -> tuple[dict[str, Any] | None, JsonResponse | None]:
    """
    Convert RFC 7591 metadata dict to Application field kwargs.

    *current_algorithm* is the stored ``algorithm`` on an update (RFC 7592
    PUT), so a client echoing the value a previous response reported is not
    refused. Returns (kwargs_dict, error_response).
    """
    kwargs = {}

    # redirect_uris
    redirect_uris = data.get("redirect_uris", [])
    if not isinstance(redirect_uris, list):
        return None, _error_response("invalid_client_metadata", "redirect_uris must be an array")
    if not all(isinstance(uri, str) for uri in redirect_uris):
        return None, _error_response("invalid_client_metadata", "Each redirect_uri must be a string")
    kwargs["redirect_uris"] = " ".join(redirect_uris)

    # client_name — always set so a request is a full replacement of the
    # metadata (RFC 7592 §2.2): on PUT an omitted client_name resets
    # Application.name to empty, consistent with the other fields below. On
    # POST this is equivalent to the model's blank default.
    kwargs["name"] = data.get("client_name", "")

    # grant_types → authorization_grant_type
    grant_types = data.get("grant_types", ["authorization_code"])
    if not isinstance(grant_types, list):
        return None, _error_response("invalid_client_metadata", "grant_types must be an array")
    if not all(isinstance(g, str) for g in grant_types):
        return None, _error_response("invalid_client_metadata", "Each grant_type must be a string")

    dot_grant, err = _resolve_grant_type(grant_types)
    if err:
        return None, err
    kwargs["authorization_grant_type"] = dot_grant

    # Fail early with RFC 7591 field names/values; deferring to
    # Application.clean() would surface DOT's internal grant type constants
    # (e.g. "authorization-code") in the error_description.
    if dot_grant in REDIRECT_REQUIRED_GRANT_TYPES and not redirect_uris:
        rfc_grant = _dot_grant_to_rfc_grant_types(dot_grant)[0]
        return None, _error_response(
            "invalid_client_metadata",
            f"redirect_uris is required for grant type {rfc_grant!r}",
        )

    # token_endpoint_auth_method → client_type
    SUPPORTED_AUTH_METHODS = ("none", "client_secret_basic", "client_secret_post")
    auth_method = data.get("token_endpoint_auth_method", "client_secret_basic")
    if auth_method not in SUPPORTED_AUTH_METHODS:
        return None, _error_response(
            "invalid_client_metadata",
            f"Unsupported token_endpoint_auth_method: {auth_method!r}. "
            f"Supported values: {', '.join(SUPPORTED_AUTH_METHODS)}",
        )
    if auth_method == "none":
        kwargs["client_type"] = "public"
    else:
        kwargs["client_type"] = "confidential"

    # id_token_signed_response_alg → algorithm (OpenID Connect Dynamic Client
    # Registration 1.0 section 2). Always set, so a PUT without it resets to
    # the default like the fields above (RFC 7592 section 2.2).
    try:
        kwargs["algorithm"] = id_token_signing_algorithm(data, current=current_algorithm)
    except UnsupportedClientMetadataError as exc:
        return None, _error_response("invalid_client_metadata", str(exc))
    # An echoed value registration would not itself grant (an administrator's
    # HS256) is kept only while the rest of this request still allows it:
    # HS256 signs with the client secret, so the client must stay confidential
    # and off the implicit grant. Application.clean() enforces the same rule,
    # but fail here with the RFC names instead.
    if kwargs["algorithm"] and kwargs["algorithm"] not in SUPPORTED_ID_TOKEN_ALGS:
        if auth_method == "none" or dot_grant == AbstractApplication.GRANT_IMPLICIT:
            return None, _error_response(
                "invalid_client_metadata",
                f"{ID_TOKEN_SIGNED_RESPONSE_ALG} {kwargs['algorithm']!r} requires a "
                "token_endpoint_auth_method other than none and a grant type other than implicit",
            )

    return kwargs, None


def _issue_registration_token(application: AbstractApplication, user: AbstractBaseUser | None) -> str:
    """
    Create a new registration AccessToken for *application* and return its raw value.

    Only the raw value is returned, because reading it back off the row is not an
    option: under ``COMPLIANT_BCP_RFC9700_TOKEN_STORAGE`` the ``token`` column is left
    blank and only the lookup checksum is persisted.

    Token scope is ``oauth2_settings.DCR_REGISTRATION_SCOPE``.
    Expiry: far-future (year 9999) when ``DCR_REGISTRATION_TOKEN_EXPIRE_SECONDS`` is None,
    otherwise ``now + DCR_REGISTRATION_TOKEN_EXPIRE_SECONDS`` seconds.
    """
    from ..generators import generate_client_secret  # reuse secret-quality token generator

    AccessToken = get_access_token_model()

    expire_seconds = oauth2_settings.DCR_REGISTRATION_TOKEN_EXPIRE_SECONDS
    if expire_seconds is None:
        expires = datetime(9999, 12, 31, 23, 59, 59, tzinfo=dt_timezone.utc)
    else:
        expires = timezone.now() + timedelta(seconds=expire_seconds)

    raw_token = generate_client_secret()
    token = AccessToken(
        application=application,
        user=user,
        expires=expires,
        scope=oauth2_settings.DCR_REGISTRATION_SCOPE,
    )
    # Assigning ``token`` directly would store a reusable credential in cleartext even
    # when the deployment asked for hashed-at-rest storage.
    set_token_value(token, raw_token)
    token.save()
    return raw_token


def _application_to_response(
    application: AbstractApplication, registration_access_token: str, request: HttpRequest
) -> dict[str, Any]:
    """Build the RFC 7591 response dict for *application*.

    *registration_access_token* is the raw token value rather than the model instance:
    under hashed-at-rest storage the stored column is blank, so the value can only come
    from whoever just issued it or from the request that presented it.
    """
    data = {
        "client_id": application.client_id,
        "redirect_uris": application.redirect_uris.split() if application.redirect_uris else [],
        "grant_types": _dot_grant_to_rfc_grant_types(application.authorization_grant_type),
        "token_endpoint_auth_method": (
            "none" if application.client_type == "public" else "client_secret_basic"
        ),
        "registration_access_token": registration_access_token,
        "registration_client_uri": request.build_absolute_uri(
            reverse("oauth2_provider:dcr-register-management", kwargs={"client_id": application.client_id})
        ),
    }
    if application.name:
        data["client_name"] = application.name
    # Reported even when the server chose it (OpenID Connect Dynamic Client
    # Registration 1.0 section 3.2: the response includes every registered
    # value, including those the provider provisioned itself).
    signing_alg = id_token_signed_response_alg(application)
    if signing_alg is not None:
        data["id_token_signed_response_alg"] = signing_alg
    return data


def _dot_grant_to_rfc_grant_types(dot_grant):
    """Return the RFC 7591 grant_types list for a DOT grant type constant."""
    reverse_map = {v: k for k, v in GRANT_TYPE_MAP.items()}
    rfc_grant = reverse_map.get(dot_grant, dot_grant)
    # For authorization_code, also surface refresh_token per RFC 7591 convention
    result = [rfc_grant]
    if dot_grant == "authorization-code":
        result.append("refresh_token")
    return result


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
class DynamicClientRegistrationView(View):
    """
    RFC 7591 — Dynamic Client Registration endpoint.

    POST /register/

    The view is ``csrf_exempt`` because DCR is an API endpoint typically called
    with no cookies at all (anonymous or ``Authorization``-header credentials).
    CSRF protection for session-cookie-authenticated requests is enforced by
    ``IsAuthenticatedDCRPermission`` in the permission layer instead; custom
    permission classes that rely on Django's session authentication should do
    the same (see ``oauth2_provider.dcr.enforce_csrf``).
    """

    def dispatch(self, request, *args, **kwargs):
        if not oauth2_settings.DCR_ENABLED:
            return JsonResponse({"error": "not_found"}, status=404)
        return super().dispatch(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        # Permission check
        if not _check_permissions(request):
            return _error_response(
                "access_denied",
                "Authentication required to register a client",
                status=401,
            )

        data, err = _parse_metadata(request.body)
        if err:
            return err

        app_kwargs, err = _build_application_kwargs(data)
        if err:
            return err

        Application = get_application_model()
        user = request.user if request.user.is_authenticated else None
        application = Application(
            user=user,
            registration_source=Application.RegistrationSource.DCR,
            **app_kwargs,
        )

        # Capture the raw secret before save() hashes it
        raw_secret = application.client_secret if application.client_type == "confidential" else None

        try:
            application.full_clean()
        except ValidationError as exc:
            return _error_response("invalid_client_metadata", _validation_error_description(exc))

        with transaction.atomic():
            application.save()
            raw_registration_token = _issue_registration_token(application, user)

        response_data = _application_to_response(application, raw_registration_token, request)
        if raw_secret:
            response_data["client_secret"] = raw_secret

        return JsonResponse(response_data, status=201)


@dataclass(frozen=True)
class _AuthenticatedRegistration:
    """A management request that presented a valid registration access token.

    ``presented_token`` is the raw token from the ``Authorization`` header. It is
    carried alongside the row because under ``COMPLIANT_BCP_RFC9700_TOKEN_STORAGE``
    the ``token`` column is blank, so the request itself is the only remaining
    source of the value the RFC 7592 read response has to echo back.
    """

    application: AbstractApplication
    registration_token: AbstractAccessToken
    presented_token: str


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
class DynamicClientRegistrationManagementView(View):
    """
    RFC 7592 — Client Configuration Endpoint.

    GET/PUT/DELETE /register/{client_id}/
    """

    def dispatch(self, request, *args, **kwargs):
        if not oauth2_settings.DCR_ENABLED:
            return JsonResponse({"error": "not_found"}, status=404)
        return super().dispatch(request, *args, **kwargs)

    def _authenticate_registration_request(
        self, request: HttpRequest, client_id: str
    ) -> _AuthenticatedRegistration | HttpResponse:
        """
        Validate Bearer token, check scope, check client_id match.

        Returns the authenticated registration, or the error response to send.
        """
        presented_token = parse_bearer_token(request.META.get("HTTP_AUTHORIZATION", ""))
        if presented_token is None:
            return _error_response(
                "invalid_token",
                "Registration access token required",
                status=401,
            )

        token_checksum = hashlib.sha256(presented_token.encode("utf-8")).hexdigest()
        AccessToken = get_access_token_model()
        try:
            token = AccessToken.objects.get(token_checksum=token_checksum)
        except AccessToken.DoesNotExist:
            return _error_response(
                "invalid_token",
                "Invalid registration access token",
                status=401,
            )

        if not token.is_valid([oauth2_settings.DCR_REGISTRATION_SCOPE]):
            return _error_response(
                "invalid_token",
                "Registration access token is expired or invalid",
                status=401,
            )

        application = token.application
        if application is None or application.client_id != client_id:
            # 401 rather than 403: per RFC 6750 the invalid_token error code
            # belongs on a 401 challenge, and the token simply isn't valid for
            # this registration URI. This also avoids confirming whether the
            # requested client_id exists.
            return _error_response("invalid_token", "Token does not match client_id", status=401)

        # RFC 7592 management only applies to dynamically registered clients.
        # This stops a regular access token that happens to carry
        # DCR_REGISTRATION_SCOPE (e.g. through scope misconfiguration) from
        # being used to reconfigure or delete a manually provisioned
        # application. This must be an equality check against DCR: the other
        # registration_source values ("manual", "cimd") are truthy strings, so
        # a "not application.registration_source" test would let every
        # application through the management endpoint.
        if application.registration_source != application.RegistrationSource.DCR:
            return _error_response(
                "invalid_token",
                "Token was not issued by the registration endpoint",
                status=401,
            )

        return _AuthenticatedRegistration(application, token, presented_token)

    def get(self, request: HttpRequest, client_id: str, *args, **kwargs) -> HttpResponse:
        auth = self._authenticate_registration_request(request, client_id)
        if isinstance(auth, HttpResponse):
            return auth

        return JsonResponse(_application_to_response(auth.application, auth.presented_token, request))

    def put(self, request: HttpRequest, client_id: str, *args, **kwargs) -> HttpResponse:
        auth = self._authenticate_registration_request(request, client_id)
        if isinstance(auth, HttpResponse):
            return auth

        application = auth.application
        response_token = auth.presented_token

        data, err = _parse_metadata(request.body)
        if err:
            return err

        app_kwargs, err = _build_application_kwargs(data, current_algorithm=application.algorithm)
        if err:
            return err

        for field, value in app_kwargs.items():
            setattr(application, field, value)

        try:
            application.full_clean()
        except ValidationError as exc:
            return _error_response("invalid_client_metadata", _validation_error_description(exc))

        with transaction.atomic():
            application.save()

            if oauth2_settings.DCR_ROTATE_REGISTRATION_TOKEN_ON_UPDATE:
                user = application.user
                response_token = _issue_registration_token(application, user)
                auth.registration_token.delete()

        return JsonResponse(_application_to_response(application, response_token, request))

    def delete(self, request: HttpRequest, client_id: str, *args, **kwargs) -> HttpResponse:
        auth = self._authenticate_registration_request(request, client_id)
        if isinstance(auth, HttpResponse):
            return auth

        auth.application.delete()
        return HttpResponse(status=204)
