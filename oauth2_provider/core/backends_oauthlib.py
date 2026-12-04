import json
import warnings
from collections.abc import Collection
from typing import Any
from urllib.parse import parse_qsl, urlparse, urlunparse

from django.http import HttpRequest
from oauthlib import oauth2
from oauthlib.common import Request as OauthlibRequest
from oauthlib.common import quote, urlencode, urlencoded
from oauthlib.oauth2 import OAuth2Error
from oauthlib.uri_validate import is_absolute_uri

from oauth2_provider.authorization_server.response_modes import (
    response_mode_permitted,
    response_type_requires_fragment,
)
from oauth2_provider.authorization_server.response_types import (
    canonical_response_type,
    canonicalize_response_type_parameter,
)
from oauth2_provider.core.bcp import bcp_compliant
from oauth2_provider.core.exceptions import FatalClientError, OAuthToolkitError
from oauth2_provider.core.utils import add_iss_to_redirect
from oauth2_provider.core.views import FORM_URLENCODED_MEDIA_TYPE
from oauth2_provider.settings import oauth2_settings


#: Name of the attribute :meth:`OAuthLibCore.authenticate_client_request` sets on the
#: Django ``HttpRequest`` to record the client it authenticated: the application when
#: authentication succeeded, ``None`` otherwise. The token introspection endpoint reads
#: it to authorize the client (RFC 7662 section 4). Private: a backend reports the client
#: by calling ``authenticate_client_request()``, never by setting this attribute itself.
_AUTHENTICATED_CLIENT_ATTRIBUTE = "_oauth2_provider_authenticated_client"


class OAuthLibCore:
    """
    Wrapper for oauth Server providing django-specific interfaces.

    Meant for things like extracting request data and converting
    everything to formats more palatable for oauthlib's Server.
    """

    def __init__(self, server=None):
        """
        :params server: An instance of oauthlib.oauth2.Server class
        """
        validator_class = oauth2_settings.OAUTH2_VALIDATOR_CLASS
        validator = validator_class()
        server_kwargs = oauth2_settings.server_kwargs
        self.server = server or oauth2_settings.OAUTH2_SERVER_CLASS(validator, **server_kwargs)

    def _get_escaped_full_path(self, request):
        """
        Django considers "safe" some characters that aren't so for oauthlib.
        We have to search for them and properly escape.
        """
        parsed = list(urlparse(request.get_full_path()))
        unsafe = set(c for c in parsed[4]).difference(urlencoded)
        for c in unsafe:
            parsed[4] = parsed[4].replace(c, quote(c, safe=b""))

        return urlunparse(parsed)

    def _get_extra_credentials(self, request):
        """
        Produce extra credentials for token response. This dictionary will be
        merged with the response.
        See also: `oauthlib.oauth2.rfc6749.TokenEndpoint.create_token_response`

        :param request: The current django.http.HttpRequest object
        :return: dictionary of extra credentials or None (default)
        """
        return None

    def _extract_params(self, request: HttpRequest) -> tuple[str, str, str, dict[str, Any]]:
        """
        Extract parameters from the Django request object.
        Such parameters will then be passed to OAuthLib to build its own
        Request object. The body should be encoded using OAuthLib urlencoded.

        The body is built from the parameters Django parsed (``extract_body``), not
        passed through, so for a POST the ``Content-Type`` header oauthlib receives
        describes that ``application/x-www-form-urlencoded`` body rather than the one
        the client sent. oauthlib checks the header at the device authorization
        endpoint and, from 5.0, at the token, revocation and introspection endpoints
        too; given the client's header it would reject a multipart body Django had
        already parsed. Which media types reach these endpoints is decided by
        ``REQUIRE_FORM_ENCODED_REQUEST_BODY`` (``FormEncodedRequestMixin``), alike on
        every oauthlib version.
        """
        uri = self._get_escaped_full_path(request)
        http_method = request.method
        headers = self.extract_headers(request)
        body = urlencode(self.extract_body(request))
        if http_method == "POST":
            headers["Content-Type"] = FORM_URLENCODED_MEDIA_TYPE
        return uri, http_method, body, headers

    def extract_headers(self, request):
        """
        Extracts headers from the Django request object
        :param request: The current django.http.HttpRequest object
        :return: a dictionary with OAuthLib needed headers
        """
        headers = request.META.copy()
        if "wsgi.input" in headers:
            del headers["wsgi.input"]
        if "wsgi.errors" in headers:
            del headers["wsgi.errors"]
        if "HTTP_AUTHORIZATION" in headers:
            headers["Authorization"] = headers["HTTP_AUTHORIZATION"]
        if "CONTENT_TYPE" in headers:
            headers["Content-Type"] = headers["CONTENT_TYPE"]
        # Add Access-Control-Allow-Origin header to the token endpoint response for authentication code grant,
        # if the origin is allowed by RequestValidator.is_origin_allowed.
        # https://github.com/oauthlib/oauthlib/pull/791
        if "HTTP_ORIGIN" in headers:
            headers["Origin"] = headers["HTTP_ORIGIN"]
        if request.is_secure():
            headers["X_DJANGO_OAUTH_TOOLKIT_SECURE"] = "1"
        elif "X_DJANGO_OAUTH_TOOLKIT_SECURE" in headers:
            del headers["X_DJANGO_OAUTH_TOOLKIT_SECURE"]

        return headers

    def extract_body(self, request):
        """
        Extracts the POST body from the Django request object

        Repeated ``resource`` parameters are preserved because RFC 8707 allows
        clients to request multiple resources by repeating the parameter. All
        other repeated parameters keep Django's last-value-wins behavior.

        :param request: The current django.http.HttpRequest object
        :return: provided POST parameters as key/value pairs
        """
        return [
            (key, value)
            for key, values in request.POST.lists()
            for value in (values if key == "resource" else values[-1:])
        ]

    def _registered_response_types(self) -> Collection[str]:
        """
        Return the response types the oauthlib server dispatches on.

        A custom server class may not keep oauthlib's endpoint registry; its
        ``response_type`` values are then passed through unchanged.
        """
        return getattr(self.server, "response_types", None) or ()

    def validate_authorization_request(self, request: HttpRequest) -> tuple[list[str], dict[str, Any]]:
        """
        A wrapper method that calls validate_authorization_request on `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        try:
            uri, http_method, body, headers = self._extract_params(request)
            # The order of a multi-valued response_type does not matter (RFC 6749
            # §3.1.1), but oauthlib dispatches on the exact string: send the ordering
            # it registered. A pushed authorization request carries it in the body.
            registered = self._registered_response_types()
            parsed = urlparse(uri)
            query = canonicalize_response_type_parameter(parsed.query, registered)
            body = canonicalize_response_type_parameter(body, registered)
            # A response type that must use the fragment defaults to it, as in
            # create_authorization_response. Make that default explicit here too:
            # oauthlib 5 applies the grant's own default response mode before it calls
            # OAuth2Validator.validate_response_type, which cannot tell a default from a
            # requested mode. A response_type no grant is registered for is handled by
            # the code grant, whose default is query, so its error would be rendered as
            # an unsupported response mode instead of redirected.
            params = parse_qsl(query, keep_blank_values=True) + parse_qsl(body, keep_blank_values=True)
            response_types = [value for name, value in params if name == "response_type"]
            if (
                len(response_types) == 1
                and response_type_requires_fragment(response_types[0])
                and all(name != "response_mode" for name, _ in params)
            ):
                query = f"{query}&response_mode=fragment" if query else "response_mode=fragment"
            if query != parsed.query:
                uri = urlunparse(parsed._replace(query=query))
            scopes, credentials = self.server.validate_authorization_request(
                uri, http_method=http_method, body=body, headers=headers
            )

            return scopes, credentials
        except oauth2.FatalClientError as error:
            raise FatalClientError(error=error)
        except oauth2.OAuth2Error as error:
            raise OAuthToolkitError(error=error)

    def create_authorization_response(self, request, scopes, credentials, allow):
        """
        A wrapper method that calls create_authorization_response on `server_class`
        instance.

        :param request: The current django.http.HttpRequest object
        :param scopes: A list of provided scopes
        :param credentials: Authorization credentials dictionary containing
                           `client_id`, `state`, `redirect_uri`, `response_type`
        :param allow: True if the user authorize the client, otherwise False
        """
        try:
            # oauthlib dispatches on the exact response_type string, so send the ordering
            # it registered (RFC 6749 §3.1.1: the order of the values does not matter).
            if "response_type" in credentials:
                credentials["response_type"] = canonical_response_type(
                    credentials["response_type"], self._registered_response_types()
                )
            # OpenID Connect Core 1.0 §3.1.2.6: a response mode that cannot be honoured
            # gets an HTTP 400 without Error Response parameters. Check it before
            # oauthlib runs, since its grants build some error redirects themselves
            # (e.g. unsupported_response_type) without consulting the validator.
            response_mode = credentials.get("response_mode")
            if response_mode and not response_mode_permitted(credentials.get("response_type"), response_mode):
                raise oauth2.InvalidRequestFatalError(
                    description="The requested response_mode is not supported for this response_type."
                )
            if not allow:
                # access_denied is raised before oauthlib's create_authorization_response,
                # which is what checks the redirect URI on the approval path.
                try:
                    credentials["redirect_uri"] = self.validate_authorization_redirect_uri(
                        request, credentials
                    )
                except oauth2.FatalClientError as error:
                    # Wrapped here: the handler below would attach the rejected redirect_uri.
                    raise FatalClientError(error=error)
                raise oauth2.AccessDeniedError(state=credentials.get("state", None))

            # add current user to credentials. this will be used by OAUTH2_VALIDATOR_CLASS
            credentials["user"] = request.user
            # oauthlib's authorization code grant (used for hybrid) builds its own error
            # redirects here, in the fragment only if response_mode is "fragment", while
            # its successful responses fall back to the fragment when the mode is
            # omitted. Make that default explicit for response types that must use the
            # fragment, so errors and successes are encoded alike. (A mode that cannot
            # be honoured is rejected in OAuth2Validator.validate_response_type.)
            if not credentials.get("response_mode") and response_type_requires_fragment(
                credentials.get("response_type")
            ):
                credentials["response_mode"] = "fragment"
            request_uri, http_method, _, request_headers = self._extract_params(request)

            headers, body, status = self.server.create_authorization_response(
                uri=request_uri,
                http_method=http_method,
                headers=request_headers,
                scopes=scopes,
                credentials=credentials,
            )
            uri = headers.get("Location", None)

            # RFC 9207 / RFC 9700 §4.4: include the `iss` authorization-response
            # parameter so clients can detect mix-up attacks. Gated by
            # COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS. Omission is an ambient config
            # posture (it would apply to every authorization response), so it is surfaced
            # by the `--deploy` system check W005 rather than a per-response warning.
            if uri is not None and oauth2_settings.COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS:
                issuer = oauth2_settings.oauth2_authorization_server_issuer(request)
                uri = add_iss_to_redirect(uri, issuer)
                headers["Location"] = uri

            return uri, headers, body, status

        except oauth2.FatalClientError as error:
            raise FatalClientError(error=error, redirect_uri=credentials["redirect_uri"])
        except oauth2.OAuth2Error as error:
            # Errors raised without an oauthlib request (e.g. access_denied above)
            # carry no response_type or response_mode; error_response needs them
            # to encode the error the same way as a successful response.
            if error.response_type is None:
                error.response_type = credentials.get("response_type")
                error.response_mode = credentials.get("response_mode")
            raise OAuthToolkitError(error=error, redirect_uri=credentials["redirect_uri"])

    def validate_authorization_redirect_uri(self, request: HttpRequest, credentials: dict) -> str:
        """
        Return the redirect URI an authorization error may be redirected to.

        oauthlib checks the client and the redirect URI in its own
        create_authorization_response, so errors the toolkit raises before that runs
        (access_denied, invalid_target) have to be checked here first. The checks and
        errors are those of oauthlib's grants:

        * no ``client_id``: ``MissingClientIdError``; a client ``validate_client_id``
          rejects: ``InvalidClientIdError``;
        * a ``redirect_uri`` that is not absolute: ``InvalidRedirectURIError``; one
          ``validate_redirect_uri`` rejects: ``MismatchingRedirectURIError``;
        * no ``redirect_uri``: the client's default (``get_default_redirect_uri``) is
          returned instead, with ``MissingRedirectURIError`` if there is none and
          ``InvalidRedirectURIError`` if it is not absolute.

        These errors are fatal: they are shown to the resource owner instead of
        redirected (RFC 6749 §4.1.2.1).

        :param request: The current django.http.HttpRequest object
        :param credentials: Authorization credentials dictionary containing
                           `client_id` and `redirect_uri`
        :return: ``credentials["redirect_uri"]``, or the client's default redirect URI
                 if it is missing
        """
        uri, http_method, body, headers = self._extract_params(request)
        oauthlib_request = OauthlibRequest(uri=uri, http_method=http_method, body=body, headers=headers)
        client_id = credentials.get("client_id")
        redirect_uri = credentials.get("redirect_uri")
        # The posted URL may carry only request_uri (stored request, PAR), so use
        # the values that oauthlib would see on the approval path.
        oauthlib_request.client_id = client_id
        oauthlib_request.redirect_uri = redirect_uri
        oauthlib_request.client = None

        # The errors are raised without the request, so they carry no redirect_uri, and
        # callers must not attach the rejected one (create_authorization_response and
        # AuthorizationView.form_valid do not).
        validator = self.server.request_validator
        if not client_id:
            raise oauth2.MissingClientIdError()
        if not validator.validate_client_id(client_id, oauthlib_request):
            raise oauth2.InvalidClientIdError()
        if redirect_uri is None:
            redirect_uri = validator.get_default_redirect_uri(client_id, oauthlib_request)
            if not redirect_uri:
                raise oauth2.MissingRedirectURIError()
            if not is_absolute_uri(redirect_uri):
                raise oauth2.InvalidRedirectURIError()
            return redirect_uri
        if not is_absolute_uri(redirect_uri):
            raise oauth2.InvalidRedirectURIError()
        if not validator.validate_redirect_uri(client_id, redirect_uri, oauthlib_request):
            raise oauth2.MismatchingRedirectURIError()
        return redirect_uri

    def create_device_authorization_response(self, request: HttpRequest):
        uri, http_method, body, headers = self._extract_params(request)
        try:
            headers, body, status = self.server.create_device_authorization_response(
                uri, http_method, body, headers
            )
            return headers, body, status
        except OAuth2Error as exc:
            return exc.headers, exc.json, exc.status_code

    def create_token_response(self, request):
        """
        A wrapper method that calls create_token_response on `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        uri, http_method, body, headers = self._extract_params(request)
        extra_credentials = self._get_extra_credentials(request)

        try:
            headers, body, status = self.server.create_token_response(
                uri, http_method, body, headers, extra_credentials
            )
            uri = headers.get("Location", None)
            return uri, headers, body, status
        except OAuth2Error as exc:
            return None, exc.headers, exc.json, exc.status_code

    def create_revocation_response(self, request):
        """
        A wrapper method that calls create_revocation_response on a
        `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        uri, http_method, body, headers = self._extract_params(request)

        headers, body, status = self.server.create_revocation_response(uri, http_method, body, headers)
        uri = headers.get("Location", None)

        return uri, headers, body, status

    def create_userinfo_response(self, request):
        """
        A wrapper method that calls create_userinfo_response on a
        `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        uri, http_method, body, headers = self._extract_params(request)
        # RFC 8707: the bearer token's audience is checked against the request URI,
        # so the URI must be absolute, as in verify_request.
        uri = request.build_absolute_uri(uri)
        try:
            headers, body, status = self.server.create_userinfo_response(uri, http_method, body, headers)
            uri = headers.get("Location", None)
            return uri, headers, body, status
        except OAuth2Error as exc:
            return None, exc.headers, exc.json, exc.status_code

    def verify_request(self, request, scopes):
        """
        A wrapper method that calls verify_request on `server_class` instance.

        :param request: The current django.http.HttpRequest object
        :param scopes: A list of scopes required to verify so that request is verified
        """
        uri, http_method, body, headers = self._extract_params(request)

        # RFC 9700 §4.3.2 / RFC 6750 §5.3: access tokens MUST NOT be transmitted in
        # the URI query string. Gated by COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT.
        if "access_token" in request.GET and bcp_compliant(
            "COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT",
            "Presenting an OAuth 2.0 access token in the URI query string",
        ):
            return False, None

        # RFC 8707: audience validation compares the token's resource indicators
        # against the request URI, so the URI must be absolute. build_absolute_uri
        # honors SECURE_PROXY_SSL_HEADER / USE_X_FORWARDED_HOST when deployed
        # behind a TLS-terminating proxy.
        uri = request.build_absolute_uri(uri)

        valid, r = self.server.verify_request(uri, http_method, body, headers, scopes=scopes)
        return valid, r

    def authenticate_client(self, request: HttpRequest) -> bool:
        """Wrapper to call  `authenticate_client` on `server_class` instance.

        Delegates to :meth:`authenticate_client_request`, so it records the
        authenticated client on *request* as well.

        :param request: The current django.http.HttpRequest object
        """
        valid, _oauthlib_request = self.authenticate_client_request(request)
        return valid

    def authenticate_client_request(self, request: HttpRequest) -> tuple[bool, OauthlibRequest]:
        """Authenticate the client of *request* and return the oauthlib request too.

        Like :meth:`authenticate_client`, but also returns the oauthlib request the
        validator worked on, so the caller can inspect the authenticated client
        (``oauthlib_request.client``) -- e.g. to authorize it for an endpoint. The
        ``client`` attribute is only meaningful when the returned flag is ``True``.

        It also records the outcome on *request*, under
        :data:`_AUTHENTICATED_CLIENT_ATTRIBUTE`: the authenticated client when the
        validator accepted it, ``None`` otherwise.

        :param request: The current django.http.HttpRequest object
        :return: ``(valid, oauthlib_request)``
        """
        uri, http_method, body, headers = self._extract_params(request)
        oauth_request = OauthlibRequest(uri, http_method, body, headers)
        valid = self.server.request_validator.authenticate_client(oauth_request)
        client = getattr(oauth_request, "client", None) if valid else None
        setattr(request, _AUTHENTICATED_CLIENT_ATTRIBUTE, client)
        return valid, oauth_request


class JSONOAuthLibCore(OAuthLibCore):
    """
    Extends the default OAuthLibCore to parse ``application/json`` request bodies.

    .. deprecated:: 3.4.1
        The OAuth token, introspection, and revocation endpoints are
        defined to use ``application/x-www-form-urlencoded`` request bodies
        (RFC 6749, RFC 7662, RFC 7009). Reading ``application/json`` on these
        endpoints is non-standard and breaks interoperability with spec-compliant
        clients. Scheduled for removal in 4.0 (see #1773).
    """

    def __init__(self, server=None):
        warnings.warn(
            "JSONOAuthLibCore (OAUTH2_PROVIDER['OAUTH2_BACKEND_CLASS'] = "
            "'oauth2_provider.core.backends_oauthlib.JSONOAuthLibCore') is deprecated and will be "
            "removed in django-oauth-toolkit 4.0. The OAuth token, "
            "introspection, and revocation endpoints are defined to use "
            "application/x-www-form-urlencoded request bodies (RFC 6749, RFC 7662, RFC 7009); "
            "reading application/json on them is non-standard and breaks interoperability "
            "with spec-compliant clients. To migrate, remove the "
            "OAUTH2_PROVIDER['OAUTH2_BACKEND_CLASS'] override (the default "
            "'oauth2_provider.core.backends_oauthlib.OAuthLibCore' reads form-encoded bodies) and "
            "have clients send application/x-www-form-urlencoded request bodies.",
            DeprecationWarning,
            stacklevel=2,
        )
        super().__init__(server)

    def extract_body(self, request):
        """
        Extracts the JSON body from the Django request object
        :param request: The current django.http.HttpRequest object
        :return: provided POST parameters "urlencodable"
        """
        try:
            body = json.loads(request.body.decode("utf-8")).items()
        except AttributeError:
            body = ""
        except ValueError:
            body = ""

        return body


def get_oauthlib_core():
    """
    Utility function that returns an instance of the configured
    ``OAUTH2_BACKEND_CLASS`` (by default
    :class:`oauth2_provider.core.backends_oauthlib.OAuthLibCore`).
    """
    validator_class = oauth2_settings.OAUTH2_VALIDATOR_CLASS
    validator = validator_class()
    server_kwargs = oauth2_settings.server_kwargs
    server = oauth2_settings.OAUTH2_SERVER_CLASS(validator, **server_kwargs)
    return oauth2_settings.OAUTH2_BACKEND_CLASS(server)


def __getattr__(name):
    # `_add_iss_to_redirect` moved to `oauth2_provider.core.utils.add_iss_to_redirect`
    # (public). Serve the old private name dynamically so existing imports keep
    # working while warning, without shadowing the canonical helper.
    if name == "_add_iss_to_redirect":
        warnings.warn(
            "oauth2_provider.core.backends_oauthlib._add_iss_to_redirect has moved to "
            "oauth2_provider.core.utils.add_iss_to_redirect. The old private name is "
            "deprecated and will be removed in django-oauth-toolkit 4.0.",
            DeprecationWarning,
            stacklevel=2,
        )
        return add_iss_to_redirect
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
