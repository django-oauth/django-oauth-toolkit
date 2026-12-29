"""Redirect schemes are case-insensitive (RFC 3986 section 3.1).

``urlparse``/``urlsplit`` lowercase the scheme of a URI, and the
redirect-URI validator already lowercases ``get_allowed_schemes()`` when a
URI is stored, so an application returning ``"HTTPS"`` could register an
https redirect URI that the request-time gates then refused.
"""

from types import SimpleNamespace

import pytest
from django.core.exceptions import DisallowedRedirect

from oauth2_provider.authorization_server.oidc.views import RPInitiatedLogoutView
from oauth2_provider.core.checks import _BCP_CONFIG_GATES
from oauth2_provider.core.exceptions import InvalidOIDCRedirectURIError
from oauth2_provider.core.http import OAuth2ResponseRedirect
from oauth2_provider.models import is_origin_allowed
from oauth2_provider.settings import oauth2_settings


@pytest.mark.parametrize(
    "redirect_to, allowed_schemes",
    [
        ("https://example.com/cb", ["HTTPS"]),
        ("HTTPS://example.com/cb", ["https"]),
        ("com.example.app:/oauth2redirect", ["Com.Example.App"]),
    ],
)
def test_oauth2_response_redirect_matches_scheme_case_insensitively(redirect_to, allowed_schemes):
    response = OAuth2ResponseRedirect(redirect_to, allowed_schemes)
    assert response.status_code == 302


def test_oauth2_response_redirect_still_refuses_other_schemes():
    with pytest.raises(DisallowedRedirect):
        OAuth2ResponseRedirect("https://example.com/cb", ["HTTP"])


class _Application:
    client_type = "confidential"

    def get_allowed_schemes(self):
        return ["HTTPS"]

    def post_logout_redirect_uri_allowed(self, uri):
        return True


def test_post_logout_redirect_uri_matches_scheme_case_insensitively():
    view = RPInitiatedLogoutView()
    # Must not raise InvalidOIDCRedirectURIError for the scheme.
    view.validate_post_logout_redirect_uri(_Application(), "https://example.com/bye")


def test_post_logout_redirect_uri_still_refuses_other_schemes():
    view = RPInitiatedLogoutView()
    with pytest.raises(InvalidOIDCRedirectURIError):
        view.validate_post_logout_redirect_uri(_Application(), "http://example.com/bye")


def test_bcp_redirect_scheme_check_fires_for_uppercase_http():
    gate = next(
        gate for name, gate, *_ in _BCP_CONFIG_GATES if name == "COMPLIANT_BCP_RFC9700_REDIRECT_URI_SCHEME"
    )
    assert gate(SimpleNamespace(ALLOWED_REDIRECT_URI_SCHEMES=["HTTP", "https"])) is True
    assert gate(SimpleNamespace(ALLOWED_REDIRECT_URI_SCHEMES=["https"])) is False


def test_is_origin_allowed_matches_allowed_schemes_case_insensitively(monkeypatch):
    monkeypatch.setattr(oauth2_settings, "ALLOWED_SCHEMES", ["HTTPS"])
    assert is_origin_allowed("https://example.com", ["https://example.com"])
    assert is_origin_allowed("HTTPS://example.com", ["https://example.com"])
    assert not is_origin_allowed("http://example.com", ["http://example.com"])
    assert not is_origin_allowed("https://other.example.com", ["https://example.com"])
