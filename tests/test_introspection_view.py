import calendar
import datetime
from unittest import mock

import pytest
from django.contrib.auth import get_user_model
from django.db import router
from django.urls import reverse
from django.utils import timezone
from oauthlib.common import Request as OauthlibRequest

from oauth2_provider.models import get_access_token_model, get_application_model
from oauth2_provider.oauth2_backends import OAuthLibCore
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.views import introspect
from oauth2_provider.views.introspect import IntrospectTokenView

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .utils import get_basic_auth_header


Application = get_application_model()
AccessToken = get_access_token_model()
UserModel = get_user_model()

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"
DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"


class NonRecordingBackend:
    """A custom backend that authenticates clients itself.

    It runs the validator directly rather than through
    ``OAuthLibCore.authenticate_client()``, so it cannot report which client
    authenticated. Bearer tokens are verified by the wrapped core.
    """

    def __init__(self, core):
        self._core = core

    def authenticate_client(self, request):
        uri, http_method, body, headers = self._core._extract_params(request)
        oauthlib_request = OauthlibRequest(uri, http_method, body, headers)
        return self._core.server.request_validator.authenticate_client(oauthlib_request)

    def verify_request(self, request, scopes):
        return self._core.verify_request(request, scopes)


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.INTROSPECTION_SETTINGS)
class TestTokenIntrospectionViews(TestCase):
    """
    Tests for Authorized Token Introspection Views
    """

    @classmethod
    def setUpTestData(cls):
        cls.resource_server_user = UserModel.objects.create_user("resource_server", "test@example.com")
        cls.test_user = UserModel.objects.create_user("bar_user", "dev@example.com")

        cls.application = Application.objects.create(
            name="Test Application",
            redirect_uris="http://localhost http://example.com http://example.org",
            user=cls.test_user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=CLEARTEXT_SECRET,
        )

        cls.resource_server_token = AccessToken.objects.create(
            user=cls.resource_server_user,
            token="12345678900",
            application=cls.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="introspection",
        )

        cls.valid_token = AccessToken.objects.create(
            user=cls.test_user,
            token="12345678901",
            application=cls.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write dolphin",
        )

        cls.invalid_token = AccessToken.objects.create(
            user=cls.test_user,
            token="12345678902",
            application=cls.application,
            expires=timezone.now() + datetime.timedelta(days=-1),
            scope="read write dolphin",
        )

        cls.token_without_user = AccessToken.objects.create(
            user=None,
            token="12345678903",
            application=cls.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write dolphin",
        )

        cls.token_without_app = AccessToken.objects.create(
            user=cls.test_user,
            token="12345678904",
            application=None,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write dolphin",
        )

    def test_view_forbidden(self):
        """
        Test that the view is restricted for logged-in users.
        """
        response = self.client.get(reverse("oauth2_provider:introspect"))
        self.assertEqual(response.status_code, 403)

    def test_view_get_valid_token(self):
        """
        Test that when you pass a valid token as URL parameter,
        a json with an active token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.get(
            reverse("oauth2_provider:introspect"), {"token": self.valid_token.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": True,
                "scope": self.valid_token.scope,
                "client_id": self.valid_token.application.client_id,
                "username": self.valid_token.user.get_username(),
                "exp": int(calendar.timegm(self.valid_token.expires.timetuple())),
            },
        )

    def test_view_get_valid_token_without_user(self):
        """
        Test that when you pass a valid token as URL parameter,
        a json with an active token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.get(
            reverse("oauth2_provider:introspect"), {"token": self.token_without_user.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": True,
                "scope": self.token_without_user.scope,
                "client_id": self.token_without_user.application.client_id,
                "exp": int(calendar.timegm(self.token_without_user.expires.timetuple())),
            },
        )

    def test_view_get_valid_token_without_app(self):
        """
        Test that when you pass a valid token as URL parameter,
        a json with an active token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.get(
            reverse("oauth2_provider:introspect"), {"token": self.token_without_app.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": True,
                "scope": self.token_without_app.scope,
                "username": self.token_without_app.user.get_username(),
                "exp": int(calendar.timegm(self.token_without_app.expires.timetuple())),
            },
        )

    def test_view_get_invalid_token(self):
        """
        Test that when you pass an invalid token as URL parameter,
        a json with an inactive token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.get(
            reverse("oauth2_provider:introspect"), {"token": self.invalid_token.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": False,
            },
        )

    def test_view_get_notexisting_token(self):
        """
        Test that when you pass an non existing token as URL parameter,
        a json with an inactive token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.get(
            reverse("oauth2_provider:introspect"), {"token": "kaudawelsch"}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": False,
            },
        )

    def test_view_post_valid_token(self):
        """
        Test that when you pass a valid token as form parameter,
        a json with an active token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": self.valid_token.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": True,
                "scope": self.valid_token.scope,
                "client_id": self.valid_token.application.client_id,
                "username": self.valid_token.user.get_username(),
                "exp": int(calendar.timegm(self.valid_token.expires.timetuple())),
            },
        )

    def test_view_post_invalid_token(self):
        """
        Test that when you pass an invalid token as form parameter,
        a json with an inactive token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": self.invalid_token.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": False,
            },
        )

    def test_view_post_notexisting_token(self):
        """
        Test that when you pass an non existing token as form parameter,
        a json with an inactive token state is provided
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": "kaudawelsch"}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": False,
            },
        )

    def test_view_post_no_token(self):
        """
        Test that when you pass no token HTTP 400 is returned
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.post(reverse("oauth2_provider:introspect"), **auth_headers)

        self.assertEqual(response.status_code, 400)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertEqual(content["error"], "invalid_request")

    def test_view_post_valid_client_creds_basic_auth(self):
        """Test HTTP basic auth working"""
        auth_headers = get_basic_auth_header(self.application.client_id, CLEARTEXT_SECRET)
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": self.valid_token.token}, **auth_headers
        )
        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": True,
                "scope": self.valid_token.scope,
                "client_id": self.valid_token.application.client_id,
                "username": self.valid_token.user.get_username(),
                "exp": int(calendar.timegm(self.valid_token.expires.timetuple())),
            },
        )

    def test_view_post_invalid_client_creds_basic_auth(self):
        """Must fail for invalid client credentials"""
        auth_headers = get_basic_auth_header(self.application.client_id, f"{CLEARTEXT_SECRET}_so_wrong")
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": self.valid_token.token}, **auth_headers
        )
        self.assertEqual(response.status_code, 403)

    def test_view_post_valid_client_creds_plaintext(self):
        """Test introspecting with credentials in request body"""
        response = self.client.post(
            reverse("oauth2_provider:introspect"),
            {
                "token": self.valid_token.token,
                "client_id": self.application.client_id,
                "client_secret": CLEARTEXT_SECRET,
            },
        )
        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIsInstance(content, dict)
        self.assertDictEqual(
            content,
            {
                "active": True,
                "scope": self.valid_token.scope,
                "client_id": self.valid_token.application.client_id,
                "username": self.valid_token.user.get_username(),
                "exp": int(calendar.timegm(self.valid_token.expires.timetuple())),
            },
        )

    def test_view_post_invalid_client_creds_plaintext(self):
        """Must fail for invalid creds in request body."""
        response = self.client.post(
            reverse("oauth2_provider:introspect"),
            {
                "token": self.valid_token.token,
                "client_id": self.application.client_id,
                "client_secret": f"{CLEARTEXT_SECRET}_so_wrong",
            },
        )
        self.assertEqual(response.status_code, 403)

    def test_select_related_in_view_for_less_db_queries(self):
        token_database = router.db_for_write(AccessToken)
        with self.assertNumQueries(1, using=token_database):
            self.client.post(reverse("oauth2_provider:introspect"))

    def test_introspect_returns_aud_for_token_with_resource(self):
        """
        Test that introspection returns aud field for tokens with resource binding (RFC 8707)
        """

        token_with_resource = AccessToken.objects.create(
            user=self.test_user,
            token="token_with_aud",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            scope="read write",
            resource=["https://api.example.com", "https://data.example.com"],
        )

        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": token_with_resource.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertIn("aud", content)
        self.assertEqual(content["aud"], ["https://api.example.com", "https://data.example.com"])

    def test_introspect_omits_aud_for_token_without_resource(self):
        """
        Test that introspection omits aud field for tokens without resource binding
        """
        auth_headers = {
            "HTTP_AUTHORIZATION": "Bearer " + self.resource_server_token.token,
        }
        response = self.client.post(
            reverse("oauth2_provider:introspect"), {"token": self.valid_token.token}, **auth_headers
        )

        self.assertEqual(response.status_code, 200)
        content = response.json()
        self.assertNotIn("aud", content)


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.INTROSPECTION_SETTINGS)
class TestTokenIntrospectionClientAuthentication(TestCase):
    """
    RFC 7662 sections 2.1 and 4: a caller authenticating as itself must
    authenticate a confidential client. The validator's device-code shortcut,
    which accepts a public client without a secret, must not open the endpoint.
    """

    @pytest.fixture(autouse=True)
    def _reset_backend_warning_memo(self):
        """The backend warning is logged once per class per process; start each test afresh."""
        introspect._warned_backends.clear()
        yield
        introspect._warned_backends.clear()

    @classmethod
    def setUpTestData(cls):
        cls.user = UserModel.objects.create_user("bar_user", "dev@example.com")

        cls.introspector = Application.objects.create(
            name="Introspector",
            user=cls.user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
            client_secret=CLEARTEXT_SECRET,
        )
        # A public client that the device-code shortcut in the validator
        # authenticates without a secret.
        cls.public_client = Application.objects.create(
            name="Public device client",
            user=cls.user,
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_DEVICE_CODE,
            client_secret=CLEARTEXT_SECRET,
        )

        expires = timezone.now() + datetime.timedelta(days=1)
        cls.target_token = AccessToken.objects.create(
            user=cls.user, token="target-token", application=cls.introspector, expires=expires, scope="read"
        )
        # Bearer path: a token with the introspection scope, issued to a public
        # client, keeps working as before.
        cls.public_client_token = AccessToken.objects.create(
            user=cls.user,
            token="public-client-token",
            application=cls.public_client,
            expires=expires,
            scope="introspection",
        )

    def _introspect(self, data=None, **headers):
        payload = {"token": self.target_token.token}
        payload.update(data or {})
        return self.client.post(reverse("oauth2_provider:introspect"), payload, **headers)

    def _assert_refused(self, response):
        # The same response an unauthenticated caller gets: a bare 403 that
        # discloses nothing about the token.
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.content, b"")

    def _with_backend(self, core):
        return mock.patch.object(IntrospectTokenView, "get_oauthlib_core", return_value=core)

    def _introspector_basic_auth(self):
        return get_basic_auth_header(self.introspector.client_id, CLEARTEXT_SECRET)

    def test_confidential_client_allowed(self):
        response = self._introspect(**self._introspector_basic_auth())
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.json()["active"], True)

    def test_public_client_refused_with_device_code_grant_type(self):
        response = self._introspect(
            {"client_id": self.public_client.client_id, "grant_type": DEVICE_CODE_GRANT_TYPE}
        )
        self._assert_refused(response)

    def test_public_client_refused_with_device_code_grant_type_and_basic_auth(self):
        response = self._introspect(
            {"grant_type": DEVICE_CODE_GRANT_TYPE},
            **get_basic_auth_header(self.public_client.client_id, "wrong"),
        )
        self._assert_refused(response)

    def test_public_client_refused_with_its_secret(self):
        response = self._introspect(**get_basic_auth_header(self.public_client.client_id, CLEARTEXT_SECRET))
        self._assert_refused(response)

    def test_public_client_bearer_token_with_introspection_scope_allowed(self):
        response = self._introspect(HTTP_AUTHORIZATION="Bearer " + self.public_client_token.token)
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.json()["active"], True)

    def test_client_authentication_ignores_a_client_request_parameter(self):
        # A validator that reports success without setting request.client leaves
        # oauthlib serving a "client" request parameter in its place.
        with mock.patch.object(OAuth2Validator, "authenticate_client", return_value=True):
            response = self._introspect({"client": "confidential"})
        self._assert_refused(response)

    def test_stricter_backend_calling_super_is_honoured(self):
        class CertificateBackend(OAuthLibCore):
            def authenticate_client(self, request):
                valid = super().authenticate_client(request)
                return valid and request.META.get("HTTP_X_CLIENT_CERT_VERIFIED") == "SUCCESS"

        with self._with_backend(CertificateBackend()):
            allowed = self._introspect(
                **self._introspector_basic_auth(), HTTP_X_CLIENT_CERT_VERIFIED="SUCCESS"
            )
            denied = self._introspect(**self._introspector_basic_auth())

        self.assertEqual(allowed.status_code, 200)
        self._assert_refused(denied)

    def test_backend_cannot_accept_a_client_that_failed_authentication(self):
        class Permissive(OAuthLibCore):
            def authenticate_client(self, request):
                super().authenticate_client(request)
                return True

        with self._with_backend(Permissive()):
            with self.assertLogs("oauth2_provider.views.introspect", "WARNING") as logs:
                response = self._introspect(
                    {"client_id": self.introspector.client_id, "client_secret": "wrong"}
                )
        self._assert_refused(response)
        self.assertIn("reported success although", logs.output[0])

    def test_backend_that_does_not_record_the_client_fails_closed(self):
        with self._with_backend(NonRecordingBackend(IntrospectTokenView.get_oauthlib_core())):
            with self.assertLogs("oauth2_provider.views.introspect", "WARNING") as logs:
                refused = self._introspect(
                    {"client_id": self.public_client.client_id, "grant_type": DEVICE_CODE_GRANT_TYPE}
                )
                self._introspect(**self._introspector_basic_auth())
            bearer = self._introspect(HTTP_AUTHORIZATION="Bearer " + self.public_client_token.token)

        self._assert_refused(refused)
        # Logged once per backend class, not on every request.
        self.assertEqual(len(logs.records), 1)
        self.assertIn("NonRecordingBackend", logs.output[0])
        # The bearer-token path does not depend on the backend reporting a client.
        self.assertEqual(bearer.status_code, 200)

    def test_device_code_shortcut_still_authenticates_at_the_token_endpoint(self):
        # The fix is scoped to introspection: the validator keeps accepting a
        # public client without a secret for the device grant itself.
        request = OauthlibRequest(
            "/token/",
            "POST",
            f"client_id={self.public_client.client_id}&grant_type={DEVICE_CODE_GRANT_TYPE}",
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertTrue(OAuth2Validator().authenticate_client(request))
