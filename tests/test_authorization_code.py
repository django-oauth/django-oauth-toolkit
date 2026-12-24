import base64
import datetime
import hashlib
import json
from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string
from jwcrypto import jwk, jwt
from jwcrypto.common import base64url_encode
from oauthlib.oauth2.rfc6749 import errors as oauthlib_errors

from oauth2_provider.authorization_server.views.base import consent_destination_host
from oauth2_provider.core.backends_oauthlib import OAuthLibCore, get_oauthlib_core
from oauth2_provider.core.exceptions import FatalClientError, OAuthToolkitError
from oauth2_provider.models import (
    get_access_token_model,
    get_application_model,
    get_grant_model,
    get_refresh_token_model,
)
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.views import ProtectedResourceView

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .utils import get_basic_auth_header, post_form


Application = get_application_model()
AccessToken = get_access_token_model()
Grant = get_grant_model()
RefreshToken = get_refresh_token_model()
UserModel = get_user_model()

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"


# mocking a protected resource view
class ResourceView(ProtectedResourceView):
    def get(self, request, *args, **kwargs):
        return "This is a protected resource"


@pytest.mark.usefixtures("oauth2_settings")
class BaseTest(TestCase):
    factory = RequestFactory()

    @classmethod
    def setUpTestData(cls):
        cls.test_user = UserModel.objects.create_user("test_user", "test@example.com", "123456")
        cls.dev_user = UserModel.objects.create_user("dev_user", "dev@example.com", "123456")

        cls.application = Application.objects.create(
            name="Test Application",
            redirect_uris=(
                "http://localhost http://example.com http://example.org custom-scheme://example.com "
                "http://example.com?foo=bar http://example.org?foo=bar "
                "http://example.com?bar=baz&foo=bar"
            ),
            user=cls.dev_user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=CLEARTEXT_SECRET,
        )

    def setUp(self):
        self.oauth2_settings.ALLOWED_REDIRECT_URI_SCHEMES = ["http", "custom-scheme"]
        self.oauth2_settings.PKCE_REQUIRED = False


class TestRegressionIssue315(BaseTest):
    """
    Test to avoid regression for the issue 315: request object
    was being reassigned when getting AuthorizationView
    """

    def test_request_is_not_overwritten(self):
        self.oauth2_settings.PKCE_REQUIRED = False
        self.client.login(username="test_user", password="123456")
        response = self.client.get(
            reverse("oauth2_provider:authorize"),
            {
                "client_id": self.application.client_id,
                "response_type": "code",
                "state": "random_state_string",
                "scope": "read write",
                "redirect_uri": "http://example.org",
            },
        )
        self.assertEqual(response.status_code, 200)
        assert "request" not in response.context_data


@pytest.mark.oauth2_settings(presets.DEFAULT_SCOPES_RW)
class TestAuthorizationCodeView(BaseTest):
    def test_skip_authorization_completely(self):
        """
        If application.skip_authorization = True, should skip the authorization page.
        """
        self.oauth2_settings.PKCE_REQUIRED = False
        self.client.login(username="test_user", password="123456")
        self.application.skip_authorization = True
        self.application.save()

        response = self.client.get(
            reverse("oauth2_provider:authorize"),
            {
                "client_id": self.application.client_id,
                "response_type": "code",
                "state": "random_state_string",
                "scope": "read write",
                "redirect_uri": "http://example.org",
            },
        )
        self.assertEqual(response.status_code, 302)

    def test_pre_auth_invalid_client(self):
        """
        Test error for an invalid client_id with response_type: code
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": "fakeclientid",
            "response_type": "code",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.context_data["url"],
            "?error=invalid_request&error_description=Invalid+client_id+parameter+value.",
        )

    def test_pre_auth_redirect_uri_mismatch_does_not_leak_registered_uris(self):
        """
        A mismatching redirect_uri is diagnosed in the log, never in the response.

        #681 asked for the allowed and the actual redirect URI to be reported when
        the match fails.  The response is rendered to whoever made the request, so
        putting the registered URIs there would let an unauthenticated caller
        enumerate a client's callbacks with nothing but its client_id; the detail
        goes to the "oauth2_provider" logger at DEBUG instead, and the response is
        left exactly as it was.
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            # Deliberately not a superstring of any registered URI, so that the
            # leak assertions below cannot pass on the request's own echo.
            "redirect_uri": "http://not-registered.example.org/cb",
        }

        with self.assertLogs("oauth2_provider", level="DEBUG") as captured:
            response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 400)
        self.assertIn("error=invalid_request", response.context_data["url"])
        self.assertIn("error_description=Mismatching+redirect+URI.", response.context_data["url"])
        # Nothing about the registered URIs may appear anywhere in the response.
        body = response.content.decode()
        for registered_uri in self.application.redirect_uris.split():
            self.assertNotIn(registered_uri, body)
            self.assertNotIn(registered_uri, response.context_data["url"])

        # ...but the log says exactly which candidates were compared and why each
        # one failed, which is what the issue asked for.
        message = "\n".join(captured.output)
        self.assertIn("redirect_uri 'http://not-registered.example.org/cb'", message)
        self.assertIn("'http://example.com': hostname differs", message)
        self.assertIn("'custom-scheme://example.com': scheme differs", message)

    def test_pre_auth_client_credentials_app_without_redirect_uri(self):
        """
        An application with no registered redirect_uris (here a client_credentials
        application, created without any) driven through the authorization code
        flow must return a 400, not raise an AssertionError (HTTP 500), when
        oauthlib resolves the default redirect URI. Regression test for #958.
        """
        self.oauth2_settings.PKCE_REQUIRED = False
        self.client.login(username="test_user", password="123456")

        cc_application = Application.objects.create(
            name="Client Credentials Application",
            user=self.dev_user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
            client_secret=CLEARTEXT_SECRET,
        )

        query_data = {
            "client_id": cc_application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 400)
        # Ensure the 400 is oauthlib's MissingRedirectURIError (invalid_request),
        # not some other 400, so we don't regress the specific error surfaced.
        self.assertEqual(
            response.context_data["url"],
            "?error=invalid_request&error_description=Missing+redirect+URI.",
        )

    def test_pre_auth_valid_client(self):
        """
        Test response for a valid client_id with response_type: code
        """
        self.oauth2_settings.PKCE_REQUIRED = False
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

        # check form is in context and form params are valid
        self.assertIn("form", response.context)

        form = response.context["form"]
        self.assertEqual(form["redirect_uri"].value(), "http://example.org")
        self.assertEqual(form["state"].value(), "random_state_string")
        self.assertEqual(form["scope"].value(), "read write")
        self.assertEqual(form["client_id"].value(), self.application.client_id)

    def test_pre_auth_malformed_stored_port_does_not_hide_valid_uri(self):
        """A redirect_uri with a malformed port stored before the port check existed is skipped (#1918)."""
        Application.objects.filter(pk=self.application.pk).update(
            redirect_uris="http://example.org:abc http://example.org"
        )
        self.client.login(username="test_user", password="123456")
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
        }
        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

    def test_pre_auth_valid_client_custom_redirect_uri_scheme(self):
        """
        Test response for a valid client_id with response_type: code
        using a non-standard, but allowed, redirect_uri scheme.
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "custom-scheme://example.com",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

        # check form is in context and form params are valid
        self.assertIn("form", response.context)

        form = response.context["form"]
        self.assertEqual(form["redirect_uri"].value(), "custom-scheme://example.com")
        self.assertEqual(form["state"].value(), "random_state_string")
        self.assertEqual(form["scope"].value(), "read write")
        self.assertEqual(form["client_id"].value(), self.application.client_id)

    def test_pre_auth_approval_prompt(self):
        tok = AccessToken.objects.create(
            user=self.test_user,
            token="1234567890",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write",
        )
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "approval_prompt": "auto",
        }
        url = reverse("oauth2_provider:authorize")
        response = self.client.get(url, data=query_data)
        self.assertEqual(response.status_code, 302)
        # user already authorized the application, but with different scopes: prompt them.
        tok.scope = "read"
        tok.save()
        response = self.client.get(url, data=query_data)
        self.assertEqual(response.status_code, 200)

    def test_pre_auth_approval_prompt_default(self):
        self.assertEqual(self.oauth2_settings.REQUEST_APPROVAL_PROMPT, "force")

        AccessToken.objects.create(
            user=self.test_user,
            token="1234567890",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write",
        )
        self.client.login(username="test_user", password="123456")
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
        }
        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

    def test_pre_auth_approval_prompt_default_override(self):
        self.oauth2_settings.REQUEST_APPROVAL_PROMPT = "auto"

        AccessToken.objects.create(
            user=self.test_user,
            token="1234567890",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write",
        )
        self.client.login(username="test_user", password="123456")
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
        }
        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 302)

    def test_pre_auth_approval_prompt_auto_checks_resources_when_enabled(self):
        resource_a = "https://api-a.example.com"
        resource_b = "https://api-b.example.com"
        self.oauth2_settings.REQUEST_APPROVAL_PROMPT = "auto"
        self.oauth2_settings.AUTO_APPROVAL_CHECK_RESOURCES = True

        token_a = AccessToken.objects.create(
            user=self.test_user,
            token="1234567890",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write",
            resource=[resource_a],
        )
        self.client.login(username="test_user", password="123456")
        base_query = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
        }
        url = reverse("oauth2_provider:authorize")

        # Same resource auto-approves
        resp_same = self.client.get(url, data={**base_query, "resource": resource_a})
        self.assertEqual(resp_same.status_code, 302)
        self.assertIn("code=", resp_same["Location"])

        # Different resource requires consent and renders requested resources
        resp_diff = self.client.get(url, data={**base_query, "resource": resource_b})
        self.assertEqual(resp_diff.status_code, 200)
        self.assertEqual(resp_diff.context["requested_resources"], [resource_b])
        self.assertContains(resp_diff, resource_b)

        # Resource-less request is not covered by resource-restricted token
        resp_none = self.client.get(url, data=base_query)
        self.assertEqual(resp_none.status_code, 200)

        # Resource-less token covers only resource-less requests
        token_a.resource = []
        token_a.save()
        resp_none_ok = self.client.get(url, data=base_query)
        self.assertEqual(resp_none_ok.status_code, 302)
        resp_with_res = self.client.get(url, data={**base_query, "resource": resource_a})
        self.assertEqual(resp_with_res.status_code, 200)

    def test_pre_auth_approval_prompt_auto_ignores_resources_by_default(self):
        self.assertFalse(self.oauth2_settings.AUTO_APPROVAL_CHECK_RESOURCES)
        self.oauth2_settings.REQUEST_APPROVAL_PROMPT = "auto"

        AccessToken.objects.create(
            user=self.test_user,
            token="1234567890",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write",
            resource=["https://api-a.example.com"],
        )
        self.client.login(username="test_user", password="123456")
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "resource": "https://api-b.example.com",
        }
        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 302)

    def test_pre_auth_default_redirect(self):
        """
        Test for default redirect uri if omitted from query string with response_type: code
        """
        self.client.login(username="test_user", password="123456")
        self.application.redirect_uris = "http://localhost"
        self.application.save()

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

        form = response.context["form"]
        self.assertEqual(form["redirect_uri"].value(), "http://localhost")

    def test_pre_auth_missing_redirect(self):
        """
        Test response if redirect_uri is missing and multiple URIs are registered.
        @see https://datatracker.ietf.org/doc/html/rfc6749#section-3.1.2.3
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 400)

    def test_pre_auth_forbibben_redirect(self):
        """
        Test error when passing a forbidden redirect_uri in query string with response_type: code
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "redirect_uri": "http://forbidden.it",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 400)

    def test_pre_auth_rejects_unregistered_query_parameters(self):
        """
        Test error when the redirect_uri carries query parameters that were not
        registered.  RFC 9700 section 2.1 requires exact matching; accepting a
        superset would let an attacker append parameters to an otherwise
        legitimate redirect URI and have the authorization server reflect them
        into the client's callback alongside the code (RFC 9700 section 4.1).
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "redirect_uri": "http://example.com?next=http://evil.example",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 400)

        # ...and the registered query on its own is still accepted and retained.
        query_data["redirect_uri"] = "http://example.com?foo=bar"
        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

    def test_pre_auth_wrong_response_type(self):
        """
        Test error when passing a wrong response_type in query string
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "WRONG",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("error=unsupported_response_type", response["Location"])

    def test_code_post_auth_allow(self):
        """
        Test authorization code is given for an allowed request with response_type: code
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("http://example.org?", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])
        self.assertIn("code=", response["Location"])

    def test_code_post_auth_deny(self):
        """
        Test error when resource owner deny access
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": False,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("error=access_denied", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])

    def test_code_post_auth_deny_response_mode_from_url(self):
        """
        A consent template that omits the response_mode field posts back to the
        original URL, which still carries response_mode=fragment.
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": False,
        }

        response = self.client.post(
            reverse("oauth2_provider:authorize") + "?response_mode=fragment", data=form_data
        )
        self.assertEqual(response.status_code, 302)
        location = urlparse(response["Location"])
        self.assertEqual(location.query, "")
        self.assertEqual(parse_qs(location.fragment)["error"], ["access_denied"])

    def test_unsupported_response_mode_rejected(self):
        """
        OpenID Connect Core 1.0 §3.1.2.6: an unsupported Response Mode gets an HTTP 400
        without Error Response parameters; the code flow is treated the same.
        """
        self.oauth2_settings.PKCE_REQUIRED = False
        self.client.login(username="test_user", password="123456")
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "response_mode": "form_post",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Location", response)

    def test_code_post_auth_deny_no_state(self):
        """
        Test optional state when resource owner deny access
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": False,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("error=access_denied", response["Location"])
        self.assertNotIn("state", response["Location"])

    def test_code_post_auth_bad_responsetype(self):
        """
        Test authorization code is given for an allowed request with a response_type not supported
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "UNKNOWN",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("http://example.org?error", response["Location"])

    def test_code_post_auth_forbidden_redirect_uri(self):
        """
        Test authorization code is given for an allowed request with a forbidden redirect_uri
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://forbidden.it",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 400)

    def test_code_post_auth_malicious_redirect_uri(self):
        """
        Test validation of a malicious redirect_uri
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "/../",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 400)

    def test_code_post_auth_allow_custom_redirect_uri_scheme(self):
        """
        Test authorization code is given for an allowed request with response_type: code
        using a non-standard, but allowed, redirect_uri scheme.
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "custom-scheme://example.com",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("custom-scheme://example.com?", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])
        self.assertIn("code=", response["Location"])

    def test_code_post_auth_deny_custom_redirect_uri_scheme(self):
        """
        Test error when resource owner deny access
        using a non-standard, but allowed, redirect_uri scheme.
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "custom-scheme://example.com",
            "response_type": "code",
            "allow": False,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("custom-scheme://example.com?", response["Location"])
        self.assertIn("error=access_denied", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])

    def test_code_post_auth_redirection_uri_with_querystring(self):
        """
        Tests that a redirection uri with query string is allowed
        and query string is retained on redirection.
        See https://rfc-editor.org/rfc/rfc6749.html#section-3.1.2
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.com?foo=bar",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("http://example.com?foo=bar", response["Location"])
        self.assertIn("code=", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])

    def test_code_post_auth_failing_redirection_uri_with_querystring(self):
        """
        Test that in case of error the querystring of the redirection uri is preserved

        See https://github.com/django-oauth/django-oauth-toolkit/issues/238
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.com?foo=bar",
            "response_type": "code",
            "allow": False,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("http://example.com?", response["Location"])
        self.assertIn("error=access_denied", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])
        self.assertIn("foo=bar", response["Location"])

    def test_code_post_auth_fails_when_redirect_uri_path_is_invalid(self):
        """
        Tests that a redirection uri is matched using scheme + netloc + path
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.com/a?foo=bar",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 400)

    def test_authorize_page_shows_where_the_user_is_sent(self):
        """The consent page names the redirect host in visible text (#1953)."""
        self.client.login(username="test_user", password="123456")

        response = self.client.get(
            reverse("oauth2_provider:authorize"),
            data={
                "client_id": self.application.client_id,
                "state": "random_state_string",
                "scope": "read write",
                "redirect_uri": "http://example.org",
                "response_type": "code",
            },
        )
        self.assertContains(response, "You will be sent to example.org.", status_code=200)
        self.assertNotContains(response, "declared by the client")

    def test_authorize_page_shows_client_id_host_when_it_is_a_url(self):
        """A URL client_id is named on the consent page, next to the redirect host."""
        self.client.login(username="test_user", password="123456")
        self.application.client_id = "https://client.example/metadata"
        self.application.redirect_uris = "http://localhost:8765/callback"
        self.application.registration_source = Application.RegistrationSource.CIMD
        self.application.save()

        response = self.client.get(
            reverse("oauth2_provider:authorize"),
            data={
                "client_id": self.application.client_id,
                "state": "random_state_string",
                "scope": "read write",
                "redirect_uri": "http://localhost:8765/callback",
                "response_type": "code",
            },
        )
        self.assertContains(response, "You will be sent to localhost:8765.", status_code=200)
        self.assertContains(response, "This name is declared by the client at client.example.")

    def _get_consent_page(self, redirect_uri):
        self.client.login(username="test_user", password="123456")
        return self.client.get(
            reverse("oauth2_provider:authorize"),
            data={
                "client_id": self.application.client_id,
                "state": "random_state_string",
                "scope": "read write",
                "redirect_uri": redirect_uri,
                "response_type": "code",
            },
        )

    def test_authorize_page_shows_a_custom_scheme_redirect_in_full(self):
        """A custom-scheme redirect has no host to name, so the page shows the whole URI."""
        response = self._get_consent_page("custom-scheme://example.com")

        self.assertContains(response, "You will be sent to custom-scheme://example.com.", status_code=200)
        self.assertNotContains(response, "You will be sent to example.com.")

    def test_authorize_page_omits_the_declared_by_notice_for_a_url_client_id_not_registered_by_cimd(self):
        """Only a CIMD client's name is declared at its client_id host."""
        self.application.client_id = "https://client.example/metadata"
        self.application.save()

        response = self._get_consent_page("http://example.org")

        self.assertContains(response, "You will be sent to example.org.", status_code=200)
        self.assertNotContains(response, "declared by the client")

    def test_authorize_page_without_application_name(self):
        """A CIMD client with no client_name gets wording that does not refer to a missing name."""
        self.application.name = ""
        self.application.client_id = "https://client.example/metadata"
        self.application.redirect_uris = "http://localhost:8765/callback"
        self.application.registration_source = Application.RegistrationSource.CIMD
        self.application.save()

        response = self._get_consent_page("http://localhost:8765/callback")

        self.assertContains(response, "Authorize this application?", status_code=200)
        self.assertContains(response, "This application is declared by the client at client.example.")
        self.assertNotContains(response, "Authorize ?")
        self.assertNotContains(response, "This name is declared")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param("https://example.org/callback", "example.org", id="https"),
        pytest.param("http://EXAMPLE.org:8080/cb", "example.org:8080", id="port-and-lowercase-host"),
        pytest.param("http://example.org:0/cb", "example.org:0", id="port-zero"),
        pytest.param("http://[::1]:8080/cb", "[::1]:8080", id="ipv6-with-port"),
        pytest.param("http://[2001:db8::1]/cb", "[2001:db8::1]", id="ipv6-without-port"),
        pytest.param("https://user:secret@example.org/cb", "example.org", id="userinfo-dropped"),
        pytest.param("http:///cb", "", id="empty-host"),
        pytest.param("example.org/callback", "", id="no-scheme-separator"),
        pytest.param("com.example.app:/callback", "", id="private-use-scheme-single-slash"),
        pytest.param("myapp://callback", "", id="custom-scheme"),
        pytest.param("app://tenant:prod", "", id="custom-scheme-invalid-port"),
        pytest.param("http://example.org:99999/cb", "", id="port-out-of-range"),
        pytest.param("http://example.org:abc/cb", "", id="port-not-a-number"),
        pytest.param("x://[abc", "", id="unclosed-ipv6-bracket"),
        pytest.param("http://[abc", "", id="unclosed-ipv6-bracket-http"),
        pytest.param("", "", id="empty"),
        pytest.param(None, "", id="none"),
    ],
)
def test_consent_destination_host(value, expected):
    assert consent_destination_host(value) == expected


class TestConsentDenialRedirectUri(BaseTest):
    """
    Regression tests for #1892.

    Denying consent, and the invalid_target error built from the consent POST,
    must not redirect to a redirect_uri that is not absolute or not registered
    for the client (RFC 6749 §4.1.2.1 and §4.2.2.1).
    """

    def setUp(self):
        super().setUp()
        self.client.login(username="test_user", password="123456")

    def _post_consent(self, **overrides):
        data = {
            "client_id": self.application.client_id,
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "scope": "read",
            "state": "s",
            "allow": False,
        }
        data.update(overrides)
        return post_form(self.client, reverse("oauth2_provider:authorize"), data=data)

    def _assert_fatal_invalid_request(self, response, description):
        """The fatal-client error page: HTTP 400, authorize.html, no redirect."""
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Location", response)
        error = response.context_data["error"]
        self.assertEqual(error.error, "invalid_request")
        self.assertEqual(error.description, description)
        self.assertIn("error=invalid_request", response.context_data["url"])
        self.assertIn(description.replace(" ", "+"), response.context_data["url"])
        self.assertTemplateUsed(response, "oauth2_provider/authorize.html")
        self.assertContains(response, "Error: invalid_request", status_code=400)
        self.assertContains(response, description, status_code=400)
        self.assertNotIn(b"attacker.example", response.content)
        self.assertNotIn("attacker.example", response.context_data["url"])

    def test_deny_unregistered_redirect_uri_is_not_redirected(self):
        response = self._post_consent(redirect_uri="http://attacker.example/cb")

        self._assert_fatal_invalid_request(response, oauthlib_errors.MismatchingRedirectURIError.description)

    def test_deny_relative_redirect_uri_is_not_redirected(self):
        response = self._post_consent(redirect_uri="/cb")

        self._assert_fatal_invalid_request(response, oauthlib_errors.InvalidRedirectURIError.description)

    def test_deny_unusable_client_is_not_redirected(self):
        with mock.patch.object(Application, "is_usable", return_value=False):
            response = self._post_consent()

        self._assert_fatal_invalid_request(response, oauthlib_errors.InvalidClientIdError.description)
        self.assertEqual(
            response.context_data["url"],
            "?error=invalid_request&error_description=Invalid+client_id+parameter+value.",
        )

    def test_deny_registered_redirect_uri_returns_access_denied(self):
        response = self._post_consent()

        self.assertEqual(response.status_code, 302)
        location = urlparse(response["Location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", "http://example.org")
        params = parse_qs(location.query)
        self.assertEqual(params["error"], ["access_denied"])
        self.assertEqual(params["state"], ["s"])

    def test_invalid_target_unregistered_redirect_uri_is_not_redirected(self):
        response = self._post_consent(
            redirect_uri="http://attacker.example/cb",
            resource="/not/absolute",
            allow=True,
        )

        self._assert_fatal_invalid_request(response, oauthlib_errors.MismatchingRedirectURIError.description)
        self.assertEqual(Grant.objects.count(), 0)

    def test_invalid_target_registered_redirect_uri_is_redirected(self):
        response = self._post_consent(resource="/not/absolute", allow=True)

        self.assertEqual(response.status_code, 302)
        location = urlparse(response["Location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", "http://example.org")
        params = parse_qs(location.query)
        self.assertEqual(params["error"], ["invalid_target"])
        self.assertEqual(params["state"], ["s"])
        self.assertEqual(Grant.objects.count(), 0)

    def test_errors_redirect_to_the_uri_the_validation_returns(self):
        # Denial and invalid_target both redirect to the URI returned by
        # validate_authorization_redirect_uri, which may be the client's default.
        cases = (
            ({"allow": False}, "access_denied"),
            ({"allow": True, "resource": "/not/absolute"}, "invalid_target"),
        )
        for overrides, error in cases:
            with self.subTest(error=error):
                with mock.patch.object(
                    OAuthLibCore, "validate_authorization_redirect_uri", return_value="http://localhost"
                ) as validate:
                    response = self._post_consent(**overrides)

                validate.assert_called_once()
                self.assertEqual(response.status_code, 302)
                location = urlparse(response["Location"])
                self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", "http://localhost")
                self.assertEqual(parse_qs(location.query)["error"], [error])

    def _deny_through_backend(self, **credentials):
        # Views that bypass AuthorizationView.form_valid call the backend directly.
        request = RequestFactory().post(reverse("oauth2_provider:authorize"))
        request.user = self.test_user
        credentials = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "s",
            **credentials,
        }
        return get_oauthlib_core().create_authorization_response(request, ["read"], credentials, allow=False)

    def test_backend_deny_unregistered_redirect_uri_raises_fatal_error(self):
        with self.assertRaises(FatalClientError) as raised:
            self._deny_through_backend(redirect_uri="http://attacker.example/cb")

        oauthlib_error = raised.exception.oauthlib_error
        self.assertIsInstance(oauthlib_error, oauthlib_errors.MismatchingRedirectURIError)
        self.assertIsNone(oauthlib_error.redirect_uri)

    def test_backend_deny_without_client_id_raises_fatal_error(self):
        with self.assertRaises(FatalClientError) as raised:
            self._deny_through_backend(client_id=None, redirect_uri="http://example.org")

        self.assertIsInstance(raised.exception.oauthlib_error, oauthlib_errors.MissingClientIdError)

    def test_backend_deny_without_redirect_uri_uses_the_default(self):
        # As in oauthlib, the default is the client's only registered redirect URI.
        self.application.redirect_uris = "http://example.org"
        self.application.save()

        with self.assertRaises(OAuthToolkitError) as raised:
            self._deny_through_backend()

        self.assertNotIsInstance(raised.exception, FatalClientError)
        oauthlib_error = raised.exception.oauthlib_error
        self.assertIsInstance(oauthlib_error, oauthlib_errors.AccessDeniedError)
        self.assertEqual(oauthlib_error.redirect_uri, "http://example.org")

    def test_backend_deny_without_redirect_uri_or_default_raises_fatal_error(self):
        # The application registers several redirect URIs, so it has no default.
        with self.assertRaises(FatalClientError) as raised:
            self._deny_through_backend()

        self.assertIsInstance(raised.exception.oauthlib_error, oauthlib_errors.MissingRedirectURIError)

    def test_backend_deny_checks_a_custom_default_redirect_uri(self):
        # A custom validator may return no default, or one that is not absolute.
        cases = (
            (None, oauthlib_errors.MissingRedirectURIError),
            ("/cb", oauthlib_errors.InvalidRedirectURIError),
        )
        for default, expected in cases:
            with self.subTest(default=default):
                with mock.patch.object(OAuth2Validator, "get_default_redirect_uri", return_value=default):
                    with self.assertRaises(FatalClientError) as raised:
                        self._deny_through_backend()

                self.assertIsInstance(raised.exception.oauthlib_error, expected)

    def test_deny_validates_the_consent_request(self):
        with mock.patch.object(
            OAuth2Validator,
            "validate_redirect_uri",
            autospec=True,
            side_effect=OAuth2Validator.validate_redirect_uri,
        ) as validate_redirect_uri:
            response = self._post_consent()

        self.assertEqual(response.status_code, 302)
        validate_redirect_uri.assert_called_once()
        oauthlib_request = validate_redirect_uri.call_args.args[3]
        self.assertEqual(oauthlib_request.http_method, "POST")
        self.assertIn("allow=False", oauthlib_request.body)
        self.assertEqual(oauthlib_request.client_id, self.application.client_id)
        self.assertEqual(oauthlib_request.client, self.application)


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class TestOIDCAuthorizationCodeView(BaseTest):
    def test_login(self):
        """
        Test login page is rendered if user is not authenticated
        """
        self.oauth2_settings.PKCE_REQUIRED = False

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "openid",
            "redirect_uri": "http://example.org",
        }
        path = reverse("oauth2_provider:authorize")
        response = self.client.get(path, data=query_data)
        # The authorization view redirects to the login page with the
        self.assertEqual(response.status_code, 302)
        scheme, netloc, path, params, query, fragment = urlparse(response["Location"])
        self.assertEqual(path, settings.LOGIN_URL)
        parsed_query = parse_qs(query)
        next = parsed_query["next"][0]
        self.assertIn(f"client_id={self.application.client_id}", next)
        self.assertIn("response_type=code", next)
        self.assertIn("state=random_state_string", next)
        self.assertIn("scope=openid", next)
        self.assertIn("redirect_uri=http%3A%2F%2Fexample.org", next)

    def test_id_token_skip_authorization_completely(self):
        """
        If application.skip_authorization = True, should skip the authorization page.
        """
        self.client.login(username="test_user", password="123456")
        self.application.skip_authorization = True
        self.application.save()

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "openid",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 302)

    def test_id_token_pre_auth_valid_client(self):
        """
        Test response for a valid client_id with response_type: code
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "openid",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

        # check form is in context and form params are valid
        self.assertIn("form", response.context)

        form = response.context["form"]
        self.assertEqual(form["redirect_uri"].value(), "http://example.org")
        self.assertEqual(form["state"].value(), "random_state_string")
        self.assertEqual(form["scope"].value(), "openid")
        self.assertEqual(form["client_id"].value(), self.application.client_id)

    def test_id_token_code_post_auth_allow(self):
        """
        Test authorization code is given for an allowed request with response_type: code
        """
        self.client.login(username="test_user", password="123456")

        form_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "openid",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=form_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("http://example.org?", response["Location"])
        self.assertIn("state=random_state_string", response["Location"])
        self.assertIn("code=", response["Location"])

    def test_prompt_login(self):
        """
        Test response for redirect when supplied with prompt: login
        """
        self.oauth2_settings.PKCE_REQUIRED = False
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "prompt": "login",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 302)

        scheme, netloc, path, params, query, fragment = urlparse(response["Location"])

        self.assertEqual(path, settings.LOGIN_URL)

        parsed_query = parse_qs(query)
        next = parsed_query["next"][0]

        self.assertIn("redirect_uri=http%3A%2F%2Fexample.org", next)
        self.assertIn("state=random_state_string", next)
        self.assertIn("scope=read+write", next)
        self.assertIn(f"client_id={self.application.client_id}", next)

        # The prompt stays in the request until the login has been verified.
        self.assertIn("prompt=login", next)

        self.client.login(username="test_user", password="123456")
        response = self.client.get(next)
        self.assertEqual(response.status_code, 200)

    def test_prompt_login_unauthenticated_single_redirect(self):
        """
        An unauthenticated prompt=login request goes straight to the login
        page: logging in satisfies the prompt, so the user must not be bounced
        to login a second time when they return to the authorization endpoint
        authenticated.
        """
        self.oauth2_settings.PKCE_REQUIRED = False

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "prompt": "login",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 302)

        scheme, netloc, path, params, query, fragment = urlparse(response["Location"])
        self.assertEqual(path, settings.LOGIN_URL)

        next = parse_qs(query)["next"][0]
        self.assertIn("prompt=login", next)
        self.assertIn("state=random_state_string", next)
        self.assertIn(f"client_id={self.application.client_id}", next)

        self.client.login(username="test_user", password="123456")
        response = self.client.get(next)
        self.assertEqual(response.status_code, 200)

    def test_prompt_none_unauthorized(self):
        """
        Test response for redirect when supplied with prompt: none

        Should redirect to redirect_uri with an error of login_required
        """
        self.oauth2_settings.PKCE_REQUIRED = False

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "prompt": "none",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 302)

        scheme, netloc, path, params, query, fragment = urlparse(response["Location"])
        parsed_query = parse_qs(query)

        self.assertIn("login_required", parsed_query["error"])
        self.assertIn("random_state_string", parsed_query["state"])

    def _prompt_none(self, **parameters):
        """A signed-in user's OpenID Connect authorization request with prompt=none.

        The view decides the login and consent outcome from the Django session
        and the user's grants; OAuth2Validator's silent-login hooks, which
        oauthlib calls for an OpenID Connect prompt=none request, allow it.
        """
        self.client.login(username="test_user", password="123456")
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "openid read",
            "redirect_uri": "http://example.org",
            "prompt": "none",
            **parameters,
        }
        return self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

    def _grant(self, scope="openid read", resource=None):
        """A token the user granted the application earlier, still valid."""
        return AccessToken.objects.create(
            user=self.test_user,
            application=self.application,
            token="granted-earlier",
            scope=scope,
            resource=resource or [],
            expires=timezone.now() + datetime.timedelta(days=1),
        )

    @staticmethod
    def _response_parameters(response):
        location = urlparse(response["Location"])
        return parse_qs(location.fragment or location.query)

    def test_prompt_none_authenticated_without_consent_is_consent_required(self):
        """A signed-in user with prompt=none must not see the consent page.

        OpenID Connect Core 1.0 section 3.1.2.1 forbids any consent UI when
        prompt is none. If the client has no prior consent, the response is
        consent_required (section 3.1.2.6).
        """
        response = self._prompt_none()

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("http://example.org"))
        parsed_query = self._response_parameters(response)
        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertEqual(parsed_query["state"], ["random_state_string"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_skip_authorization_still_returns_a_code(self):
        """An in-house client that skips consent still gets a code for prompt=none."""
        self.application.skip_authorization = True
        self.application.save()

        response = self._prompt_none()

        self.assertEqual(response.status_code, 302)
        parsed_query = self._response_parameters(response)
        self.assertIn("code", parsed_query)
        self.assertNotIn("error", parsed_query)

    def test_prompt_none_prior_grant_returns_a_code(self):
        """A grant the user already made is the client's pre-configured consent.

        OpenID Connect Core 1.0 section 3.1.2.1 only calls for an error when
        the client has no pre-configured consent, so a standard Relying Party
        renewing silently (no approval_prompt, REQUEST_APPROVAL_PROMPT left at
        its default of force) gets a code rather than consent_required.
        """
        self._grant()

        response = self._prompt_none()

        self.assertEqual(response.status_code, 302)
        parsed_query = self._response_parameters(response)
        self.assertIn("code", parsed_query)
        self.assertNotIn("error", parsed_query)

    def test_prompt_none_prior_grant_approval_prompt_auto_returns_a_code(self):
        self._grant()

        response = self._prompt_none(approval_prompt="auto")

        self.assertEqual(response.status_code, 302)
        parsed_query = self._response_parameters(response)
        self.assertIn("code", parsed_query)
        self.assertNotIn("error", parsed_query)

    def test_prompt_none_prior_grant_for_narrower_scopes_is_consent_required(self):
        """A grant that does not cover the scopes requested is not consent for them."""
        self._grant(scope="openid")

        response = self._prompt_none()

        self.assertEqual(response.status_code, 302)
        parsed_query = self._response_parameters(response)
        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_hybrid_consent_required_in_fragment(self):
        """A hybrid flow error goes in the fragment, like its successful response
        (OpenID Connect Core 1.0 section 3.3.2.6)."""
        self.application.authorization_grant_type = Application.GRANT_OPENID_HYBRID
        self.application.save()

        response = self._prompt_none(response_type="code id_token", nonce="random_nonce_string")

        self.assertEqual(response.status_code, 302)
        location = urlparse(response["Location"])
        self.assertEqual(location.query, "")
        parsed_fragment = parse_qs(location.fragment)
        self.assertEqual(parsed_fragment["error"], ["consent_required"])
        self.assertEqual(parsed_fragment["state"], ["random_state_string"])

    def test_prompt_none_revoked_grant_is_consent_required(self):
        """A grant the user revoked is not consent any more."""
        self._grant().revoke()

        parsed_query = self._response_parameters(self._prompt_none())

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_expired_grant_is_consent_required(self):
        token = self._grant()
        token.expires = timezone.now() - datetime.timedelta(seconds=1)
        token.save()

        parsed_query = self._response_parameters(self._prompt_none())

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_another_users_grant_is_consent_required(self):
        token = self._grant()
        token.user = self.dev_user
        token.save()

        parsed_query = self._response_parameters(self._prompt_none())

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_another_clients_grant_is_consent_required(self):
        token = self._grant()
        token.application = Application.objects.create(
            name="Other Application",
            redirect_uris="http://example.org",
            user=self.dev_user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
        )
        token.save()

        parsed_query = self._response_parameters(self._prompt_none())

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_prior_grant_approval_prompt_force_returns_a_code(self):
        """approval_prompt=force cannot ask again when prompt=none forbids asking."""
        self._grant()

        parsed_query = self._response_parameters(self._prompt_none(approval_prompt="force"))

        self.assertIn("code", parsed_query)
        self.assertNotIn("error", parsed_query)

    def test_prompt_none_consent_required_carries_iss(self):
        """RFC 9207 section 2: iss is on error responses too."""
        self.oauth2_settings.COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS = True

        parsed_query = self._response_parameters(self._prompt_none())

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertEqual(parsed_query["iss"], ["http://localhost/o"])

    def test_prompt_none_without_openid_is_consent_required(self):
        """A plain OAuth 2.0 request with prompt=none is answered like an OpenID
        Connect one, as the anonymous case already is with login_required."""
        parsed_query = self._response_parameters(self._prompt_none(scope="read"))

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertNotIn("code", parsed_query)

    def test_prompt_none_grant_for_another_resource_is_consent_required(self):
        """RFC 8707: consent for one resource is not consent for another."""
        self._grant(resource=["https://a.example/api"])

        parsed_query = self._response_parameters(self._prompt_none(resource="https://b.example/api"))

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertFalse(Grant.objects.exists())

    def test_prompt_none_resource_bound_grant_does_not_cover_an_unrestricted_request(self):
        """A request without a resource asks for an unrestricted audience, which a
        grant for one resource does not cover."""
        self._grant(resource=["https://a.example/api"])

        parsed_query = self._response_parameters(self._prompt_none())

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertFalse(Grant.objects.exists())

    def test_prompt_none_unrestricted_grant_does_not_cover_a_resource_request(self):
        """No resource is a distinct value, not a wildcard (ADR 0001)."""
        self._grant()

        parsed_query = self._response_parameters(self._prompt_none(resource="https://a.example/api"))

        self.assertEqual(parsed_query["error"], ["consent_required"])
        self.assertFalse(Grant.objects.exists())

    def test_prompt_none_grant_covering_the_resource_returns_a_code(self):
        self._grant(resource=["https://a.example/api", "https://b.example/api"])

        parsed_query = self._response_parameters(self._prompt_none(resource="https://a.example/api"))

        self.assertNotIn("error", parsed_query)
        grant = Grant.objects.get(code=parsed_query["code"][0])
        self.assertEqual(grant.resource, ["https://a.example/api"])

    def test_prompt_none_approval_prompt_auto_keeps_its_scopes_only_scan(self):
        """approval_prompt=auto answers prompt=none as it answers any request: a
        token narrowed to a resource at the token endpoint, for an approval that
        named none, still counts (ADR 0001 changes auto behind a setting)."""
        self._grant(resource=["https://a.example/api"])

        parsed_query = self._response_parameters(self._prompt_none(approval_prompt="auto"))

        self.assertIn("code", parsed_query)
        self.assertNotIn("error", parsed_query)

    def test_prompt_none_open_redirect_no_client(self):
        """
        Regression test for the prompt=none open redirect.

        An unauthenticated request with prompt=none, an attacker-controlled
        redirect_uri and *no* client_id must not redirect at all: the missing
        client_id is a fatal error, so the error page is rendered instead of
        any Location header being emitted.
        """
        query_data = {
            "prompt": "none",
            # http is in ALLOWED_REDIRECT_URI_SCHEMES (see BaseTest.setUp), so
            # pre-fix this request was 302'd to the attacker origin rather than
            # being rejected by scheme validation.
            "redirect_uri": "http://attacker.example/cb",
            "state": "phish-123",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Location", response)

    def test_prompt_none_open_redirect_unregistered_redirect_uri(self):
        """
        Regression test for the prompt=none open redirect.

        Even with a valid client_id, an unauthenticated prompt=none request
        with a redirect_uri that is not registered for that client must not
        redirect at all: the mismatching redirect_uri is a fatal error, so the
        error page is rendered instead of any Location header being emitted.
        """
        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "scope": "openid",
            "prompt": "none",
            "redirect_uri": "http://attacker.example/cb",
            "state": "phish-123",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 400)
        self.assertNotIn("Location", response)

    def test_prompt_none_combined_with_other_values_is_rejected(self):
        """
        prompt is a space-delimited list, and none is mutually exclusive with
        the other values (OIDC Core 1.0 section 3.1.2.1): the combination is
        rejected as invalid_request rather than falling through to an
        interactive login redirect (which would display UI that prompt=none
        forbids).
        """
        self.oauth2_settings.PKCE_REQUIRED = False

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "scope": "openid",
            "prompt": "none login",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("http://example.org"))
        parsed_query = parse_qs(urlparse(response["Location"]).query)
        self.assertIn("invalid_request", parsed_query["error"])


class BaseAuthorizationCodeTokenView(BaseTest):
    def get_auth(self, scope="read write"):
        """
        Helper method to retrieve a valid authorization code
        """
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": scope,
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        return query_dict["code"].pop()

    def generate_pkce_codes(self, algorithm, length=43):
        """
        Helper method to generate pkce codes
        """
        code_verifier = get_random_string(length)
        if algorithm == "S256":
            code_challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).decode().rstrip("=")
            )
        else:
            code_challenge = code_verifier
        return code_verifier, code_challenge

    def get_pkce_auth(self, code_challenge, code_challenge_method):
        """
        Helper method to retrieve a valid authorization code using pkce
        """
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        return query_dict["code"].pop()


@pytest.mark.oauth2_settings(presets.DEFAULT_SCOPES_RW)
class TestAuthorizationCodeTokenView(BaseAuthorizationCodeTokenView):
    def test_token_request_redirect_uri_mismatch_does_not_leak_the_grant_uri(self):
        """
        Same contract on the token endpoint leg: RFC 6749 section 4.1.3 requires
        the redirect_uri to be identical to the one used at authorization, and the
        mismatch is diagnosed in the log rather than in the token response.
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org/not-the-one-used",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        with self.assertLogs("oauth2_provider", level="DEBUG") as captured:
            response = post_form(
                self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
            )

        self.assertEqual(response.status_code, 400)
        self.assertNotIn("http://example.org?foo=bar", response.content.decode())

        message = "\n".join(captured.output)
        self.assertIn("redirect_uri 'http://example.org/not-the-one-used'", message)
        self.assertIn("RFC 6749 section 4.1.3", message)
        # The authorization code is a credential; it must not reach the log.
        self.assertNotIn(authorization_code, message)

    def test_basic_auth(self):
        """
        Request an access token using basic authentication for client authentication
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_refresh(self):
        """
        Request an access token using a refresh token
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        # make a second token request to be sure the previous refresh token remains valid, see #65
        authorization_code = self.get_auth()
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("access_token" in content)

        # check refresh token cannot be used twice
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("invalid_grant" in content.values())

    def test_refresh_with_long_token(self):
        """
        Request an access token using a refresh token longer than 255 characters,
        as issued by e.g. Microsoft. Long tokens are looked up via their SHA-256
        checksum, see issue #1601.
        """
        self.oauth2_settings.REFRESH_TOKEN_GENERATOR = lambda request: "x" * 300 + get_random_string(32)
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)
        self.assertGreater(len(content["refresh_token"]), 255)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("access_token" in content)
        self.assertGreater(len(content["refresh_token"]), 255)

        # check refresh token cannot be used twice
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("invalid_grant" in content.values())

    def test_refresh_with_grace_period_long_token(self):
        """
        The grace period returns the previously issued (plaintext) refresh token,
        which must survive the round trip for tokens longer than 255 characters.
        """
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        self.oauth2_settings.REFRESH_TOKEN_GENERATOR = lambda request: "x" * 300 + get_random_string(32)
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)
        self.assertGreater(len(content["refresh_token"]), 255)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        first_access_token = content["access_token"]
        first_refresh_token = content["refresh_token"]

        # within the grace period the same tokens are returned
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["access_token"], first_access_token)
        self.assertEqual(content["refresh_token"], first_refresh_token)

    def test_refresh_with_grace_period(self):
        """
        Request an access token using a refresh token
        """
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        # make a second token request to be sure the previous refresh token remains valid, see #65
        authorization_code = self.get_auth()
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("access_token" in content)
        first_access_token = content["access_token"]
        first_refresh_token = content["refresh_token"]

        # check access token returns same data if used twice, see #497
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("access_token" in content)
        self.assertEqual(content["access_token"], first_access_token)
        # refresh token should be the same as well
        self.assertTrue("refresh_token" in content)
        self.assertEqual(content["refresh_token"], first_refresh_token)

    def _issue_token_pair(self, auth_headers):
        """Run the authorization code flow and return the token endpoint's response body."""
        authorization_code = self.get_auth()
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        return json.loads(response.content.decode("utf-8"))

    def _assert_revoked_refresh_token_is_not_honored(self):
        # A refresh token killed through the RFC 7009 endpoint must stay dead even inside
        # the grace window: "the token cannot be used again after the revocation"
        # (RFC 7009 section 2.1). The window exists for a rotation retry, and a revoked
        # token was never superseded by one (#1816).
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        self.client.login(username="test_user", password="123456")
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)
        content = self._issue_token_pair(auth_headers)
        refresh_token = content["refresh_token"]

        response = post_form(
            self.client,
            reverse("oauth2_provider:revoke-token"),
            data={"token": refresh_token, "token_type_hint": "refresh_token"},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 200)

        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")
        # ...and it was not resurrected as a fresh live row carrying the same value.
        checksum = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        self.assertFalse(RefreshToken.objects.filter(token_checksum=checksum, revoked__isnull=True).exists())

    def test_revoked_refresh_token_not_honored_in_grace_period_with_rotation(self):
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = True
        self._assert_revoked_refresh_token_is_not_honored()

    def test_revoked_refresh_token_not_honored_in_grace_period_without_rotation(self):
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = False
        self._assert_revoked_refresh_token_is_not_honored()

    def test_refresh_token_generator_collision_is_invalid_grant(self):
        # ``token_checksum`` is unique, so a generator that returns an already-stored value
        # cannot mint a second row. That must surface as a failed grant, not a 500 (#1816).
        self.client.login(username="test_user", password="123456")
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)
        self.oauth2_settings.REFRESH_TOKEN_GENERATOR = lambda request: "a-constant-refresh-token"
        content = self._issue_token_pair(auth_headers)
        self.assertEqual(content["refresh_token"], "a-constant-refresh-token")

        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": content["refresh_token"]},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(json.loads(response.content.decode("utf-8"))["error"], "invalid_grant")

    def test_refresh_invalidates_old_tokens(self):
        """
        Ensure existing refresh tokens are cleaned up when issuing new ones
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))

        rt = content["refresh_token"]
        at = content["access_token"]

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        refresh_token = RefreshToken.objects.filter(token=rt).first()
        self.assertIsNotNone(refresh_token.revoked)
        self.assertFalse(AccessToken.objects.filter(token=at).exists())

    def test_refresh_no_scopes(self):
        """
        Request an access token using a refresh token without passing any scope
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("access_token" in content)

    def test_refresh_bad_scopes(self):
        """
        Request an access token using a refresh token and wrong scopes
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": "read write nuke",
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_refresh_fail_repeating_requests(self):
        """
        Try refreshing an access token with the same refresh token more than once
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_refresh_repeating_requests_revokes_old_token(self):
        """
        If a refresh token is reused, the server should invalidate *all* access tokens that have a relation
        to the reused token. This forces a malicious actor to be logged out.
        The server can't determine whether the first or the second client was legitimate, so it needs to
        revoke both.
        See https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-29#name-recommendations
        """
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = True
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }
        # First response works as usual
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        new_tokens = json.loads(response.content.decode("utf-8"))

        # Second request fails
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

        # Previously returned tokens are now invalid as well
        new_token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": new_tokens["refresh_token"],
            "scope": new_tokens["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=new_token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_reuse_protection_family_revocation_is_constant_in_family_size(self):
        """
        Reuse detection has to revoke the family in a constant number of queries.
        A rotating client adds a row to its family on every refresh and the family never
        shrinks, so with a per-row sweep a client stuck on a retry timer turned every one
        of its requests into a locking SELECT per token that session had ever been
        issued. See issue #1809.
        """
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = True
        self.client.login(username="test_user", password="123456")
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        def replay_stale_token(historical_members):
            """Rotate once, age the family, then replay the stale token. Returns the
            number of queries the replay took."""
            response = post_form(
                self.client,
                reverse("oauth2_provider:token"),
                data={
                    "grant_type": "authorization_code",
                    "code": self.get_auth(),
                    "redirect_uri": "http://example.org",
                },
                **auth_headers,
            )
            content = json.loads(response.content.decode("utf-8"))
            refresh_data = {
                "grant_type": "refresh_token",
                "refresh_token": content["refresh_token"],
                "scope": content["scope"],
            }
            response = post_form(
                self.client, reverse("oauth2_provider:token"), data=refresh_data, **auth_headers
            )
            self.assertEqual(response.status_code, 200)

            token_family = RefreshToken.objects.get(token=content["refresh_token"]).token_family
            for i in range(historical_members):
                RefreshToken.objects.create(
                    user=self.test_user,
                    application=self.application,
                    token=f"historical refresh token {token_family} {i}",
                    token_family=token_family,
                    revoked=timezone.now(),
                )

            with CaptureQueriesContext(connection) as captured:
                response = post_form(
                    self.client, reverse("oauth2_provider:token"), data=refresh_data, **auth_headers
                )
            self.assertEqual(response.status_code, 400)
            self.assertFalse(
                RefreshToken.objects.filter(token_family=token_family, revoked__isnull=True).exists(),
                "the replay must still take the whole family down",
            )
            return len(captured.captured_queries)

        young_family = replay_stale_token(2)
        old_family = replay_stale_token(30)
        self.assertEqual(
            young_family,
            old_family,
            f"revoking the family cost {young_family} queries for 3 members and "
            f"{old_family} for 31, so the sweep still scales with the family size",
        )

    def test_refresh_repeating_requests(self):
        """
        Trying to refresh an access token with the same refresh token more than
        once succeeds in the grace period and fails outside
        """
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        # try refreshing outside the refresh window, see #497
        rt = RefreshToken.objects.get(token=content["refresh_token"])
        self.assertIsNotNone(rt.revoked)
        rt.revoked = timezone.now() - datetime.timedelta(minutes=10)  # instead of mocking out datetime
        rt.save()

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_refresh_repeating_requests_grace_period_with_reuse_protection(self):
        """
        Trying to refresh an access token with the same refresh token more than
        once succeeds. Should work within the grace period, but should revoke previous tokens
        """
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = True
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        refresh_token_1 = content["refresh_token"]
        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token_1,
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        refresh_token_2 = json.loads(response.content.decode("utf-8"))["refresh_token"]

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        refresh_token_3 = json.loads(response.content.decode("utf-8"))["refresh_token"]

        self.assertEqual(refresh_token_2, refresh_token_3)

        # Let the first refresh token expire
        rt = RefreshToken.objects.get(token=refresh_token_1)
        rt.revoked = timezone.now() - datetime.timedelta(minutes=10)
        rt.save()

        # Using the expired token fails
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

        # Because we used the expired token, the recently issued token is also revoked
        new_token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token_2,
            "scope": content["scope"],
        }
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=new_token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_reuse_protection_stale_token_within_grace_period_is_rejected(self):
        """
        With reuse protection, the grace period only covers the immediately preceding
        refresh token (a client retrying because it did not receive the rotated token).
        A token that is several generations old must be rejected -- and must trigger
        family revocation -- even while its ``revoked`` timestamp is still inside the
        grace window. See issue #1617.
        """
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 1000
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = True
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={
                "grant_type": "authorization_code",
                "code": authorization_code,
                "redirect_uri": "http://example.org",
            },
            **auth_headers,
        )
        content = json.loads(response.content.decode("utf-8"))
        refresh_token_1 = content["refresh_token"]
        scope = content["scope"]

        # R1 -> R2 (fresh, distinct token)
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token_1, "scope": scope},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 200)
        refresh_token_2 = json.loads(response.content.decode("utf-8"))["refresh_token"]
        self.assertNotEqual(refresh_token_2, refresh_token_1)

        # R2 -> R3 (fresh, distinct token): the chain has now advanced past R1
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token_2, "scope": scope},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 200)
        refresh_token_3 = json.loads(response.content.decode("utf-8"))["refresh_token"]
        self.assertNotEqual(refresh_token_3, refresh_token_2)

        # Reusing R1 -- now two generations old -- within the grace window must fail,
        # not mint a new token pair. The scope is intentionally omitted here: with the
        # scope present the request happened to fail for an unrelated reason (the stale
        # token's original scopes resolve to empty); without it, the pre-fix code minted
        # brand-new tokens.
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token_1},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 400)

        # And the replay must revoke the whole family, so R3 is now unusable too.
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token_3, "scope": scope},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 400)

    def test_refresh_within_grace_period_when_descendant_refresh_token_is_gone(self):
        """
        Reusing a refresh token within the grace period must not raise (HTTP 500) when
        the access token it previously minted still exists but that access token's own
        refresh token has been removed -- e.g. cleaned up by ``clear_expired`` or revoked
        by a concurrent rotation. See issue #1687.
        """
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 300
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={
                "grant_type": "authorization_code",
                "code": authorization_code,
                "redirect_uri": "http://example.org",
            },
            **auth_headers,
        )
        content = json.loads(response.content.decode("utf-8"))
        refresh_token_1 = content["refresh_token"]

        # RT1 -> AT2 / RT2
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token_1, "scope": content["scope"]},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 200)
        access_token_2 = json.loads(response.content.decode("utf-8"))["access_token"]

        # Simulate clear_expired() / a concurrent rotation removing RT2 while AT2 survives.
        access_token_2_obj = AccessToken.objects.get(token=access_token_2)
        RefreshToken.objects.filter(access_token=access_token_2_obj).delete()
        self.assertTrue(AccessToken.objects.filter(pk=access_token_2_obj.pk).exists())

        # Reuse RT1 within the grace window: previous behavior dereferenced a now-missing
        # refresh token and raised AttributeError (500). It must return a usable response.
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            data={"grant_type": "refresh_token", "refresh_token": refresh_token_1, "scope": content["scope"]},
            **auth_headers,
        )
        self.assertEqual(response.status_code, 200)
        body = json.loads(response.content.decode("utf-8"))
        # Grace-period idempotency: the surviving previously-minted access token (AT2) is
        # returned, not a freshly minted one.
        self.assertEqual(body["access_token"], access_token_2)
        # ...and the re-issued refresh token must actually exist (be usable) and be bound to
        # that same surviving access token row.
        returned_refresh_token = RefreshToken.objects.filter(token=body["refresh_token"]).first()
        self.assertIsNotNone(returned_refresh_token)
        self.assertEqual(returned_refresh_token.access_token_id, access_token_2_obj.pk)

    def test_refresh_repeating_requests_non_rotating_tokens(self):
        """
        Try refreshing an access token with the same refresh token more than once when not rotating tokens.
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        self.assertTrue("refresh_token" in content)

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": content["refresh_token"],
            "scope": content["scope"],
        }
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = False

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

    def test_refresh_with_deleted_token(self):
        """
        Ensure that using a deleted refresh token returns 400
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "scope": "read write",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        # get a refresh token
        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )

        content = json.loads(response.content.decode("utf-8"))
        rt = content["refresh_token"]

        token_request_data = {
            "grant_type": "refresh_token",
            "refresh_token": rt,
            "scope": "read write",
        }

        # delete the access token
        AccessToken.objects.filter(token=content["access_token"]).delete()

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_basic_auth_bad_authcode(self):
        """
        Request an access token using a bad authorization code
        """
        self.client.login(username="test_user", password="123456")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": "BLAH",
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_basic_auth_bad_granttype(self):
        """
        Request an access token using a bad grant_type string
        """
        self.client.login(username="test_user", password="123456")

        token_request_data = {"grant_type": "UNKNOWN", "code": "BLAH", "redirect_uri": "http://example.org"}
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_basic_auth_grant_expired(self):
        """
        Request an access token using an expired grant token
        """
        self.client.login(username="test_user", password="123456")
        g = Grant(
            application=self.application,
            user=self.test_user,
            code="BLAH",
            expires=timezone.now(),
            redirect_uri="",
            scope="",
        )
        g.save()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": "BLAH",
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)

    def test_basic_auth_bad_secret(self):
        """
        Request an access token using basic authentication for client authentication
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, "BOOM!")

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 401)

    def test_basic_auth_wrong_auth_type(self):
        """
        Request an access token using basic authentication for client authentication
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }

        user_pass = "{0}:{1}".format(self.application.client_id, CLEARTEXT_SECRET)
        auth_string = base64.b64encode(user_pass.encode("utf-8"))
        auth_headers = {
            "HTTP_AUTHORIZATION": "Wrong " + auth_string.decode("utf-8"),
        }

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 401)

    def test_request_body_params(self):
        """
        Request an access token using client_type: public
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "client_secret": CLEARTEXT_SECRET,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_request_body_params_client_typo(self):
        """
        Verify that using incorrect parameter name (client instead of client_id) returns invalid_client error
        """
        self.client.login(username="test_user", password="123456")
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client": self.application.client_id,
            "client_secret": CLEARTEXT_SECRET,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 401)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["error"], "invalid_client")

    def test_public(self):
        """
        Request an access token using client_type: public
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_public_pkce_S256_authorize_get(self):
        """
        Request an access token using client_type: public
        and PKCE enabled. Tests if the authorize get is successful
        for the S256 algorithm and form data are properly passed.
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("S256")

        query_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertContains(response, 'value="S256"', count=1, status_code=200)
        self.assertContains(response, 'value="{0}"'.format(code_challenge), count=1, status_code=200)

    def test_public_pkce_plain_authorize_get(self):
        """
        Request an access token using client_type: public
        and PKCE enabled. Tests if the authorize get is successful
        for the plain algorithm and form data are properly passed.
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("plain")

        query_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
            "code_challenge": code_challenge,
            "code_challenge_method": "plain",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertContains(response, 'value="plain"', count=1, status_code=200)
        self.assertContains(response, 'value="{0}"'.format(code_challenge), count=1, status_code=200)

    def test_public_pkce_S256(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with the S256 algorithm
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("S256")
        authorization_code = self.get_pkce_auth(code_challenge, "S256")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "code_verifier": code_verifier,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_public_pkce_plain(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with the plain algorithm
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("plain")
        authorization_code = self.get_pkce_auth(code_challenge, "plain")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "code_verifier": code_verifier,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_public_pkce_invalid_algorithm(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with an invalid algorithm
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("invalid")

        query_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
            "code_challenge": code_challenge,
            "code_challenge_method": "invalid",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("error=invalid_request", response["Location"])

    def test_public_pkce_missing_code_challenge(self):
        """
        Request an access token using client_type: public
        and PKCE enabled but with the code_challenge missing
        """
        self.oauth2_settings.PKCE_REQUIRED = True
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.skip_authorization = True
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("S256")

        query_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
            "code_challenge_method": "S256",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn("error=invalid_request", response["Location"])

    def test_public_pkce_missing_code_challenge_method(self):
        """
        Request an access token using client_type: public
        and PKCE enabled but with the code_challenge_method missing
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("S256")

        query_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
            "code_challenge": code_challenge,
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

    def test_public_pkce_S256_invalid_code_verifier(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with the S256 algorithm and an invalid code_verifier
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("S256")
        authorization_code = self.get_pkce_auth(code_challenge, "S256")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "code_verifier": "invalid",
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 400)

    def test_public_pkce_plain_invalid_code_verifier(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with the plain algorithm and an invalid code_verifier
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("plain")
        authorization_code = self.get_pkce_auth(code_challenge, "plain")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "code_verifier": "invalid",
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 400)

    def test_public_pkce_S256_missing_code_verifier(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with the S256 algorithm and the code_verifier missing
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("S256")
        authorization_code = self.get_pkce_auth(code_challenge, "S256")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 400)

    def test_public_pkce_plain_missing_code_verifier(self):
        """
        Request an access token using client_type: public
        and PKCE enabled with the plain algorithm and the code_verifier missing
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        code_verifier, code_challenge = self.generate_pkce_codes("plain")
        authorization_code = self.get_pkce_auth(code_challenge, "plain")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 400)

    def test_malicious_redirect_uri(self):
        """
        Request an access token using client_type: public and ensure redirect_uri is
        properly validated.
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        authorization_code = self.get_auth()

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "/../",
            "client_id": self.application.client_id,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertEqual(data["error"], "invalid_request")
        self.assertEqual(
            data["error_description"],
            oauthlib_errors.MismatchingRedirectURIError.description,
        )

    def test_code_exchange_succeed_when_redirect_uri_match(self):
        """
        Tests code exchange succeed when redirect uri matches the one used for code request
        """
        self.client.login(username="test_user", password="123456")

        # retrieve a valid authorization code
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org?foo=bar",
            "response_type": "code",
            "allow": True,
        }
        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        authorization_code = query_dict["code"].pop()

        # exchange authorization code for a valid access token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org?foo=bar",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_code_exchange_fails_when_redirect_uri_does_not_match(self):
        """
        Tests code exchange fails when redirect uri does not match the one used for code request
        """
        self.client.login(username="test_user", password="123456")

        # retrieve a valid authorization code
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org?foo=bar",
            "response_type": "code",
            "allow": True,
        }
        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        authorization_code = query_dict["code"].pop()

        # exchange authorization code for a valid access token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org?foo=baraa",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertEqual(data["error"], "invalid_request")
        self.assertEqual(
            data["error_description"],
            oauthlib_errors.MismatchingRedirectURIError.description,
        )

    def test_code_exchange_succeed_when_redirect_uri_match_with_multiple_query_params(
        self,
    ):
        """
        Tests code exchange succeed when redirect uri matches the one used for code request
        """
        self.client.login(username="test_user", password="123456")
        self.application.redirect_uris = "http://localhost http://example.com?bar=baz&foo=bar"
        self.application.save()

        # retrieve a valid authorization code
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.com?bar=baz&foo=bar",
            "response_type": "code",
            "allow": True,
        }
        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        authorization_code = query_dict["code"].pop()

        # exchange authorization code for a valid access token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.com?bar=baz&foo=bar",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "read write")
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class TestOIDCAuthorizationCodeTokenView(BaseAuthorizationCodeTokenView):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.application.algorithm = Application.RS256_ALGORITHM
        cls.application.save()

    def test_id_token_public(self):
        """
        Request an access token using client_type: public
        """
        self.client.login(username="test_user", password="123456")

        self.application.client_type = Application.CLIENT_PUBLIC
        self.application.save()
        authorization_code = self.get_auth(scope="openid")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "scope": "openid",
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "openid")
        self.assertIn("access_token", content)
        self.assertIn("id_token", content)
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

    def test_id_token_code_exchange_succeed_when_redirect_uri_match_with_multiple_query_params(
        self,
    ):
        """
        Tests code exchange succeed when redirect uri matches the one used for code request
        """
        self.client.login(username="test_user", password="123456")
        self.application.redirect_uris = "http://localhost http://example.com?bar=baz&foo=bar"
        self.application.save()

        # retrieve a valid authorization code
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "openid",
            "redirect_uri": "http://example.com?bar=baz&foo=bar",
            "response_type": "code",
            "allow": True,
        }
        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        authorization_code = query_dict["code"].pop()

        # exchange authorization code for a valid access token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.com?bar=baz&foo=bar",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content.decode("utf-8"))
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "openid")
        self.assertIn("access_token", content)
        self.assertIn("id_token", content)
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class TestOIDCAuthorizationCodeHSAlgorithm(BaseAuthorizationCodeTokenView):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.application.algorithm = Application.HS256_ALGORITHM
        # HS256 uses the client secret as the HMAC signing key, so it must be stored
        # unhashed for the relying party to be able to verify the ID token.
        cls.application.hash_client_secret = False
        cls.application.client_secret = CLEARTEXT_SECRET
        cls.application.save()

    def setUp(self):
        super().setUp()
        self.oauth2_settings.OIDC_RSA_PRIVATE_KEY = None

    def test_id_token(self):
        """
        Request an access token using an HS256 application
        """
        self.client.login(username="test_user", password="123456")

        authorization_code = self.get_auth(scope="openid")

        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "client_secret": CLEARTEXT_SECRET,
            "scope": "openid",
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        content = response.json()
        self.assertEqual(content["token_type"], "Bearer")
        self.assertEqual(content["scope"], "openid")
        self.assertIn("access_token", content)
        self.assertIn("id_token", content)
        self.assertEqual(content["expires_in"], self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS)

        # Check decoding JWT using HS256
        key = self.application.jwk_key
        assert key.kty == "oct"
        jwt_token = jwt.JWT(key=key, jwt=content["id_token"])
        claims = json.loads(jwt_token.claims)
        assert claims["sub"] == str(self.test_user.pk)

        # The ID token must be verifiable by a relying party holding the *plaintext* client
        # secret (the shared HS256 key), not just by the server's own jwk_key. This fails if
        # the token was signed with a hashed secret.
        rp_key = jwk.JWK(kty="oct", k=base64url_encode(CLEARTEXT_SECRET))
        rp_verified = jwt.JWT(key=rp_key, jwt=content["id_token"])
        assert json.loads(rp_verified.claims)["sub"] == str(self.test_user.pk)


@pytest.mark.oauth2_settings(presets.DEFAULT_SCOPES_RW)
class TestAuthorizationCodeProtectedResource(BaseTest):
    def test_resource_access_allowed(self):
        self.client.login(username="test_user", password="123456")

        # retrieve a valid authorization code
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "read write",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
        }
        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        authorization_code = query_dict["code"].pop()

        # exchange authorization code for a valid access token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        access_token = content["access_token"]

        # use token to access the resource
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + access_token,
        }
        request = self.factory.get("/fake-resource", **auth_headers)
        request.user = self.test_user

        view = ResourceView.as_view()
        response = view(request)
        self.assertEqual(response, "This is a protected resource")

    def test_resource_access_deny(self):
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + "faketoken",
        }
        request = self.factory.get("/fake-resource", **auth_headers)
        request.user = self.test_user

        view = ResourceView.as_view()
        response = view(request)
        self.assertEqual(response.status_code, 403)


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class TestOIDCAuthorizationCodeProtectedResource(BaseTest):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.application.algorithm = Application.RS256_ALGORITHM
        cls.application.save()

    def test_id_token_resource_access_allowed(self):
        self.client.login(username="test_user", password="123456")

        # retrieve a valid authorization code
        authcode_data = {
            "client_id": self.application.client_id,
            "state": "random_state_string",
            "scope": "openid",
            "redirect_uri": "http://example.org",
            "response_type": "code",
            "allow": True,
        }
        response = self.client.post(reverse("oauth2_provider:authorize"), data=authcode_data)
        query_dict = parse_qs(urlparse(response["Location"]).query)
        authorization_code = query_dict["code"].pop()

        # exchange authorization code for a valid access token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": authorization_code,
            "redirect_uri": "http://example.org",
        }
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)

        response = post_form(
            self.client, reverse("oauth2_provider:token"), data=token_request_data, **auth_headers
        )
        content = json.loads(response.content.decode("utf-8"))
        access_token = content["access_token"]
        id_token = content["id_token"]

        # use token to access the resource
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + access_token,
        }
        request = self.factory.get("/fake-resource", **auth_headers)
        request.user = self.test_user

        view = ResourceView.as_view()
        response = view(request)
        self.assertEqual(response, "This is a protected resource")

        # use id_token to access the resource
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + id_token,
        }
        request = self.factory.get("/fake-resource", **auth_headers)
        request.user = self.test_user

        view = ResourceView.as_view()
        response = view(request)
        self.assertEqual(response, "This is a protected resource")


@pytest.mark.oauth2_settings(presets.DEFAULT_SCOPES_RO)
class TestDefaultScopes(BaseTest):
    def test_pre_auth_default_scopes(self):
        """
        Test response for a valid client_id with response_type: code using default scopes
        """
        self.client.login(username="test_user", password="123456")

        query_data = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "redirect_uri": "http://example.org",
        }

        response = self.client.get(reverse("oauth2_provider:authorize"), data=query_data)
        self.assertEqual(response.status_code, 200)

        # check form is in context and form params are valid
        self.assertIn("form", response.context)

        form = response.context["form"]
        self.assertEqual(form["redirect_uri"].value(), "http://example.org")
        self.assertEqual(form["state"].value(), "random_state_string")
        self.assertEqual(form["scope"].value(), "read")
        self.assertEqual(form["client_id"].value(), self.application.client_id)


@pytest.mark.usefixtures("oauth2_settings")
class TestResourceIndicators(BaseTest):
    """Test RFC 8707 Resource Indicators support"""

    def test_authorization_code_stores_resource(self):
        """Test that authorization code grant stores resource parameter in Grant"""
        self.client.login(username="test_user", password="123456")

        # Authorization request with resource
        auth_params = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "redirect_uri": "http://example.org",
            "scope": "read write",
            "resource": "https://api.example.com/resource",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=auth_params)
        self.assertEqual(response.status_code, 302)

        # Extract code from redirect
        redirect_url = response["Location"]
        code = parse_qs(urlparse(redirect_url).query)["code"][0]

        # Verify Grant has resource stored as list
        grant = Grant.objects.get(code=code)
        self.assertEqual(grant.resource, ["https://api.example.com/resource"])

    def test_authorization_form_rejects_invalid_resource(self):
        """A tampered hidden resource form field is rejected with invalid_target"""
        self.client.login(username="test_user", password="123456")

        auth_params = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "redirect_uri": "http://example.org",
            "scope": "read write",
            "resource": "/not/absolute",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=auth_params)
        self.assertEqual(response.status_code, 302)
        self.assertIn("error=invalid_target", response["Location"])
        # RFC 6749: the error redirect must echo the client's state
        self.assertIn("state=random_state_string", response["Location"])
        self.assertEqual(Grant.objects.count(), 0)

    def test_token_exchange_propagates_resource(self):
        """Test that token exchange propagates resource from Grant to AccessToken"""
        self.client.login(username="test_user", password="123456")

        # Authorization request with resource
        auth_params = {
            "client_id": self.application.client_id,
            "response_type": "code",
            "state": "random_state_string",
            "redirect_uri": "http://example.org",
            "scope": "read write",
            "resource": "https://api.example.com/resource",
            "allow": True,
        }

        response = self.client.post(reverse("oauth2_provider:authorize"), data=auth_params)
        self.assertEqual(response.status_code, 302)

        # Extract code from redirect
        redirect_url = response["Location"]
        code = parse_qs(urlparse(redirect_url).query)["code"][0]

        # Exchange code for token
        token_request_data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://example.org",
            "client_id": self.application.client_id,
            "client_secret": CLEARTEXT_SECRET,
        }

        response = post_form(self.client, reverse("oauth2_provider:token"), data=token_request_data)
        self.assertEqual(response.status_code, 200)

        # Verify AccessToken has resource from Grant
        response_data = response.json()
        token = AccessToken.objects.get(token=response_data["access_token"])
        self.assertEqual(token.resource, ["https://api.example.com/resource"])
