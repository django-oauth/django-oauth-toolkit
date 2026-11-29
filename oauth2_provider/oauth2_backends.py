import json
import warnings
from urllib.parse import parse_qsl, urlparse, urlunparse
from urllib.parse import urlencode as stdlib_urlencode

from django.http import HttpRequest
from oauthlib import oauth2
from oauthlib.common import Request as OauthlibRequest
from oauthlib.common import quote, urlencode, urlencoded
from oauthlib.oauth2 import OAuth2Error
from oauthlib.uri_validate import is_absolute_uri

from .bcp import bcp_compliant
from .exceptions import FatalClientError, OAuthToolkitError
from .settings import oauth2_settings


def _add_iss_to_redirect(uri, issuer):
    """
    Append the RFC 9207 ``iss`` parameter to an authorization-response redirect URI.

    The parameter is added to the fragment for implicit responses (which carry their
    parameters in the fragment) and to the query component otherwise.
    """
    parts = list(urlparse(uri))
    # RFC 9207 requires a single, unambiguous issuer, so drop any pre-existing `iss`
    # from BOTH the query and the fragment (e.g. one carried in the registered redirect
    # URI) before adding the server's value to whichever component carries the response.
    query = [(k, v) for k, v in parse_qsl(parts[4], keep_blank_values=True) if k != "iss"]
    fragment = [(k, v) for k, v in parse_qsl(parts[5], keep_blank_values=True) if k != "iss"]
    if parts[5]:  # fragment present -> implicit/hybrid front-channel response
        fragment.append(("iss", issuer))
    else:
        query.append(("iss", issuer))
    parts[4] = stdlib_urlencode(query)
    parts[5] = stdlib_urlencode(fragment)
    return urlunparse(parts)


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

    def _extract_params(self, request):
        """
        Extract parameters from the Django request object.
        Such parameters will then be passed to OAuthLib to build its own
        Request object. The body should be encoded using OAuthLib urlencoded.
        """
        uri = self._get_escaped_full_path(request)
        http_method = request.method
        headers = self.extract_headers(request)
        body = urlencode(self.extract_body(request))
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

    def validate_authorization_request(self, request):
        """
        A wrapper method that calls validate_authorization_request on `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        try:
            uri, http_method, body, headers = self._extract_params(request)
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
                uri = _add_iss_to_redirect(uri, issuer)
                headers["Location"] = uri

            return uri, headers, body, status

        except oauth2.FatalClientError as error:
            raise FatalClientError(error=error, redirect_uri=credentials["redirect_uri"])
        except oauth2.OAuth2Error as error:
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

    def authenticate_client(self, request):
        """Wrapper to call  `authenticate_client` on `server_class` instance.

        :param request: The current django.http.HttpRequest object
        """
        uri, http_method, body, headers = self._extract_params(request)
        oauth_request = OauthlibRequest(uri, http_method, body, headers)
        return self.server.request_validator.authenticate_client(oauth_request)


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
            "'oauth2_provider.oauth2_backends.JSONOAuthLibCore') is deprecated and will be "
            "removed in django-oauth-toolkit 4.0. The OAuth token, "
            "introspection, and revocation endpoints are defined to use "
            "application/x-www-form-urlencoded request bodies (RFC 6749, RFC 7662, RFC 7009); "
            "reading application/json on them is non-standard and breaks interoperability "
            "with spec-compliant clients. To migrate, remove the "
            "OAUTH2_PROVIDER['OAUTH2_BACKEND_CLASS'] override (the default "
            "'oauth2_provider.oauth2_backends.OAuthLibCore' reads form-encoded bodies) and "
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
    Utility function that returns an instance of
    `oauth2_provider.backends.OAuthLibCore`
    """
    validator_class = oauth2_settings.OAUTH2_VALIDATOR_CLASS
    validator = validator_class()
    server_kwargs = oauth2_settings.server_kwargs
    server = oauth2_settings.OAUTH2_SERVER_CLASS(validator, **server_kwargs)
    return oauth2_settings.OAUTH2_BACKEND_CLASS(server)
