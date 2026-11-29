import calendar
import hashlib
import logging
import threading

from django.core.exceptions import ObjectDoesNotExist
from django.http import HttpRequest, JsonResponse
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt

from ..compat import login_not_required
from ..models import AbstractApplication, get_access_token_model
from ..oauth2_backends import _AUTHENTICATED_CLIENT_ATTRIBUTE
from ..views.generic import ClientProtectedScopedResourceView


log = logging.getLogger(__name__)

# Stored under _AUTHENTICATED_CLIENT_ATTRIBUTE before the backend runs: still there
# afterwards means the backend did not report which client it authenticated.
_NOT_REPORTED = object()

# (backend class qualified name, message) pairs already logged, so that a backend
# which cannot report the authenticated client is logged once per process rather
# than on every introspection request.
_warned_backends: set[tuple[str, str]] = set()
_warned_backends_lock = threading.Lock()

_NOT_REPORTED_MESSAGE = (
    "Introspection refused on the client-authentication path: %s authenticated the client "
    "without OAuthLibCore.authenticate_client() recording which client it was, so it cannot "
    "be checked for being confidential (logged once per backend class)"
)
_REFUSED_MESSAGE = (
    "Introspection refused on the client-authentication path: %s reported success although "
    "OAuthLibCore.authenticate_client() did not authenticate the client, so no client is "
    "authorized (logged once per backend class)"
)


def _warn_backend_once(backend: type, message: str) -> None:
    """Log *message* about *backend*, once per backend class and message."""
    name = f"{backend.__module__}.{backend.__qualname__}"
    with _warned_backends_lock:
        if (name, message) in _warned_backends:
            return
        _warned_backends.add((name, message))
    log.warning(message, name)


@method_decorator(csrf_exempt, name="dispatch")
@method_decorator(login_not_required, name="dispatch")
class IntrospectTokenView(ClientProtectedScopedResourceView):
    """
    Implements an endpoint for token introspection based
    on RFC 7662 https://rfc-editor.org/rfc/rfc7662.html

    To prevent token scanning, RFC 7662 section 2.1 requires some form of
    authorization to call the endpoint, such as client authentication or a separate
    access token, and section 4 requires the caller to authenticate. The request
    must either authenticate a confidential client (HTTP Basic or client credentials
    in the body) or pass an OAuth2 Bearer Token which is allowed to access the
    scope `introspection`.
    """

    required_scopes = ["introspection"]

    def authenticate_client(self, request: HttpRequest) -> bool:
        """Authenticate the client and require it to be confidential.

        RFC 7662 section 4 requires the caller to authenticate, so only a
        confidential client counts: the validator accepts a public client without a
        secret on a device-code request, and that must not open this endpoint.

        The backend's own ``authenticate_client()`` decides whether the client
        authenticated, so a custom backend's policy always applies. The client is the
        one ``OAuthLibCore.authenticate_client()`` recorded on *request* while it ran.
        A backend that reports success without recording one cannot say which client
        authenticated, so it is refused.

        A client that authenticates but is not confidential is treated as not
        authenticated, so the request falls through to the bearer-token path and is
        refused there unless it also carries an access token with the
        ``introspection`` scope.
        """
        core = self.get_oauthlib_core()
        # Overwrite whatever the request already carries, so only a client the
        # backend records during this call is ever read back.
        setattr(request, _AUTHENTICATED_CLIENT_ATTRIBUTE, _NOT_REPORTED)
        if not core.authenticate_client(request):
            return False
        client = getattr(request, _AUTHENTICATED_CLIENT_ATTRIBUTE, _NOT_REPORTED)
        if client is _NOT_REPORTED:
            # The backend authenticated the client without going through
            # OAuthLibCore.authenticate_client(), so the client cannot be checked:
            # fail closed. The bearer-token path is unaffected.
            _warn_backend_once(type(core), _NOT_REPORTED_MESSAGE)
            return False
        if client is None:
            # The backend reported success although OAuthLibCore refused the client,
            # e.g. ``return super().authenticate_client(request) or other_check()``.
            _warn_backend_once(type(core), _REFUSED_MESSAGE)
            return False
        # Anything but an application is refused: oauthlib serves request parameters
        # as attributes of its request, so when a custom validator leaves
        # request.client unset, a "client" parameter shows up there as a string.
        if (
            not isinstance(client, AbstractApplication)
            or client.client_type != AbstractApplication.CLIENT_CONFIDENTIAL
        ):
            log.debug(
                "Introspection refused: client %r did not authenticate as a confidential client",
                getattr(client, "client_id", None),
            )
            return False
        return True

    @staticmethod
    def get_token_response(token_value=None):
        if token_value is None:
            return JsonResponse(
                {"error": "invalid_request", "error_description": "Token parameter is missing."},
                status=400,
            )
        try:
            token_checksum = hashlib.sha256(token_value.encode("utf-8")).hexdigest()
            token = (
                get_access_token_model()
                .objects.select_related("user", "application")
                .get(token_checksum=token_checksum)
            )
        except ObjectDoesNotExist:
            return JsonResponse({"active": False}, status=200)
        else:
            if token.is_valid():
                data = {
                    "active": True,
                    "scope": token.scope,
                    "exp": int(calendar.timegm(token.expires.timetuple())),
                }
                if token.application:
                    data["client_id"] = token.application.client_id
                if token.user:
                    data["username"] = token.user.get_username()

                # RFC 8707: Include audience list if token has resource binding
                audiences = token.resource
                if audiences:
                    data["aud"] = audiences

                return JsonResponse(data)
            else:
                return JsonResponse({"active": False}, status=200)

    def get(self, request, *args, **kwargs):
        """
        Get the token from the URL parameters.
        URL: https://example.com/introspect?token=mF_9.B5f-4.1JqM

        :param request:
        :param args:
        :param kwargs:
        :return:
        """
        return self.get_token_response(request.GET.get("token", None))

    def post(self, request, *args, **kwargs):
        """
        Get the token from the body form parameters.
        Body: token=mF_9.B5f-4.1JqM

        :param request:
        :param args:
        :param kwargs:
        :return:
        """
        return self.get_token_response(request.POST.get("token", None))
