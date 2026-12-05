import contextlib
import datetime
import json
import logging
import secrets

import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.core.exceptions import ImproperlyConfigured
from django.http import HttpRequest
from django.utils import timezone
from jwcrypto import jwt
from jwcrypto.common import JWException
from oauthlib.common import Request
from oauthlib.oauth2.rfc6749 import errors as rfc6749_errors

from oauth2_provider.core.backends_oauthlib import get_oauthlib_core
from oauth2_provider.core.exceptions import FatalClientError
from oauth2_provider.models import (
    get_access_token_model,
    get_application_model,
    get_grant_model,
    get_refresh_token_model,
)
from oauth2_provider.oauth2_validators import (
    _MAX_AUDIENCES,
    OAuth2Validator,
    _is_usable_audience,
    _peek_unverified_claims,
)

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .common_testing import OAuth2ProviderTransactionTestCase as TransactionTestCase
from .utils import (
    MALFORMED_JWTS,
    UNVERIFIABLE_TOKENS,
    KeyLookupBeforeIssue1949Validator,
    _json_serialization,
    _unsigned_jws,
    get_basic_auth_header,
    unsigned_jws_for_audience,
)


try:
    from unittest import mock
except ImportError:
    import mock


UserModel = get_user_model()
Application = get_application_model()
AccessToken = get_access_token_model()
Grant = get_grant_model()
RefreshToken = get_refresh_token_model()

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"
CLEARTEXT_BLANK_SECRET = ""


@contextlib.contextmanager
def always_invalid_token():
    # NOTE: This can happen if someone swaps the AccessToken model and
    # updates `is_valid` such that it has some criteria on top of
    # `is_expired` and `allow_scopes`.
    original_is_valid = AccessToken.is_valid
    AccessToken.is_valid = mock.MagicMock(return_value=False)
    try:
        yield
    finally:
        AccessToken.is_valid = original_is_valid


@pytest.mark.usefixtures("oauth2_settings")
class TestOAuth2Validator(TransactionTestCase):
    def setUp(self):
        self.user = UserModel.objects.create_user("user", "test@example.com", "123456")
        self.request = mock.MagicMock(wraps=Request)
        self.request.user = self.user
        self.request.grant_type = "not client"
        self.validator = OAuth2Validator()
        self.application = Application.objects.create(
            client_id="client_id",
            client_secret=CLEARTEXT_SECRET,
            user=self.user,
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_PASSWORD,
        )
        self.request.client = self.application

        self.blank_secret_request = mock.MagicMock(wraps=Request)
        self.blank_secret_request.user = self.user
        self.blank_secret_request.grant_type = "not client"
        self.blank_secret_application = Application.objects.create(
            client_id="blank_secret_client_id",
            client_secret=CLEARTEXT_BLANK_SECRET,
            user=self.user,
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_PASSWORD,
        )
        self.blank_secret_request.client = self.blank_secret_application

    def tearDown(self):
        self.application.delete()

    def test_authenticate_request_body(self):
        self.request.client_id = "client_id"
        self.assertFalse(self.validator._authenticate_request_body(self.request))

        self.request.client_secret = ""
        self.assertFalse(self.validator._authenticate_request_body(self.request))

        self.request.client_secret = "wrong_client_secret"
        self.assertFalse(self.validator._authenticate_request_body(self.request))

        self.request.client_secret = CLEARTEXT_SECRET
        self.assertTrue(self.validator._authenticate_request_body(self.request))

        self.blank_secret_request.client_id = "blank_secret_client_id"
        self.assertTrue(self.validator._authenticate_request_body(self.blank_secret_request))

        self.blank_secret_request.client_secret = CLEARTEXT_BLANK_SECRET
        self.assertTrue(self.validator._authenticate_request_body(self.blank_secret_request))

        self.blank_secret_request.client_secret = "wrong_client_secret"
        self.assertFalse(self.validator._authenticate_request_body(self.blank_secret_request))

    def test_authenticate_request_body_unhashed_secret(self):
        self.application.client_secret = CLEARTEXT_SECRET
        self.application.hash_client_secret = False
        self.application.save()

        self.request.client_id = "client_id"
        self.request.client_secret = CLEARTEXT_SECRET
        self.assertTrue(self.validator._authenticate_request_body(self.request))

        self.application.hash_client_secret = True
        self.application.save()

    def test_extract_basic_auth(self):
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic 123456"}
        self.assertEqual(self.validator._extract_basic_auth(self.request), "123456")
        self.request.headers = {}
        self.assertIsNone(self.validator._extract_basic_auth(self.request))
        self.request.headers = {"HTTP_AUTHORIZATION": "Dummy 123456"}
        self.assertIsNone(self.validator._extract_basic_auth(self.request))
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic"}
        self.assertIsNone(self.validator._extract_basic_auth(self.request))
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic 123456 789"}
        self.assertEqual(self.validator._extract_basic_auth(self.request), "123456 789")

    def test_authenticate_basic_auth_hashed_secret(self):
        self.request.encoding = "utf-8"
        self.request.headers = get_basic_auth_header("client_id", CLEARTEXT_SECRET)
        self.assertTrue(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_unhashed_secret(self):
        self.application.client_secret = CLEARTEXT_SECRET
        self.application.hash_client_secret = False
        self.application.save()

        self.request.encoding = "utf-8"
        self.request.headers = get_basic_auth_header("client_id", CLEARTEXT_SECRET)
        self.assertTrue(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_default_encoding(self):
        self.request.encoding = None
        self.request.headers = get_basic_auth_header("client_id", CLEARTEXT_SECRET)
        self.assertTrue(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_wrong_client_id(self):
        self.request.encoding = "utf-8"
        self.request.headers = get_basic_auth_header("wrong_id", CLEARTEXT_SECRET)
        self.assertFalse(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_wrong_client_secret(self):
        self.request.encoding = "utf-8"
        self.request.headers = get_basic_auth_header("client_id", "wrong_secret")
        self.assertFalse(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_wrong_client_secret_not_logged(self):
        """The client secret must never be written to the logs (basic auth)."""
        self.request.encoding = "utf-8"
        self.request.headers = get_basic_auth_header("client_id", "super_secret_value")
        with self.assertLogs("oauth2_provider", level="DEBUG") as logs:
            self.assertFalse(self.validator._authenticate_basic_auth(self.request))
        self.assertNotIn("super_secret_value", "\n".join(logs.output))

    def test_authenticate_request_body_wrong_client_secret_not_logged(self):
        """The client secret must never be written to the logs (body auth)."""
        self.request.client_id = "client_id"
        self.request.client_secret = "super_secret_value"
        with self.assertLogs("oauth2_provider", level="DEBUG") as logs:
            self.assertFalse(self.validator._authenticate_request_body(self.request))
        self.assertNotIn("super_secret_value", "\n".join(logs.output))

    def test_authenticate_basic_auth_undecodable_credentials_not_logged(self):
        """The raw credential string must not be logged when base64/unicode decoding fails."""
        self.request.encoding = "utf-8"

        # Not valid base64 -> hits the base64 decode failure branch.
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic not_base64"}
        with self.assertLogs("oauth2_provider", level="DEBUG") as logs:
            self.assertFalse(self.validator._authenticate_basic_auth(self.request))
        output = "\n".join(logs.output)
        # Assert the base64-decode-failure branch actually ran (not some later path) ...
        self.assertIn("can't be decoded as base64", output)
        # ... and that it did not log the raw credential string.
        self.assertNotIn("not_base64", output)

        # "test" b64-decodes to non-utf-8 bytes, so it deterministically hits the unicode
        # decode failure branch (same known fixture as test_authenticate_basic_auth_not_utf8).
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic test"}
        with self.assertLogs("oauth2_provider", level="DEBUG") as logs:
            self.assertFalse(self.validator._authenticate_basic_auth(self.request))
        output = "\n".join(logs.output)
        # Assert the unicode-decode-failure branch actually ran ...
        self.assertIn("can't be decoded as unicode", output)
        # ... and that it did not log the raw credential string.
        self.assertNotIn("test", output)

    def test_authenticate_basic_auth_not_b64_auth_string(self):
        self.request.encoding = "utf-8"
        # Can"t b64decode
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic not_base64"}
        self.assertFalse(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_invalid_b64_string(self):
        self.request.encoding = "utf-8"
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic ZHVtbXk=:ZHVtbXk=\n"}
        self.assertFalse(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_not_utf8(self):
        self.request.encoding = "utf-8"
        # b64decode("test") will become b"\xb5\xeb-", it can"t be decoded as utf-8
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic test"}
        self.assertFalse(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_basic_auth_public_app_with_device_code(self):
        self.request.grant_type = "urn:ietf:params:oauth:grant-type:device_code"
        self.request.headers = get_basic_auth_header("client_id", CLEARTEXT_SECRET)
        self.application.client_type = Application.CLIENT_PUBLIC
        self.assertTrue(self.validator._authenticate_basic_auth(self.request))

    def test_authenticate_check_secret(self):
        hashed = make_password(CLEARTEXT_SECRET)
        self.assertTrue(self.validator._check_secret(CLEARTEXT_SECRET, CLEARTEXT_SECRET))
        self.assertTrue(self.validator._check_secret(CLEARTEXT_SECRET, hashed))
        self.assertFalse(self.validator._check_secret(hashed, hashed))
        self.assertFalse(self.validator._check_secret(hashed, CLEARTEXT_SECRET))

    def test_authenticate_client_id(self):
        self.assertTrue(self.validator.authenticate_client_id("client_id", self.request))

    def test_authenticate_client_id_fail(self):
        self.application.client_type = Application.CLIENT_CONFIDENTIAL
        self.application.save()
        self.assertFalse(self.validator.authenticate_client_id("client_id", self.request))
        self.assertFalse(self.validator.authenticate_client_id("fake_client_id", self.request))

    def test_client_authentication_required(self):
        self.request.headers = {"HTTP_AUTHORIZATION": "Basic 123456"}
        self.assertTrue(self.validator.client_authentication_required(self.request))
        self.request.headers = {}
        self.request.client_id = "client_id"
        self.request.client_secret = CLEARTEXT_SECRET
        self.assertTrue(self.validator.client_authentication_required(self.request))
        self.request.client_secret = ""
        self.assertFalse(self.validator.client_authentication_required(self.request))
        self.application.client_type = Application.CLIENT_CONFIDENTIAL
        self.application.save()
        self.request.client = ""
        self.assertTrue(self.validator.client_authentication_required(self.request))

    def test_load_application_loads_client_id_when_request_has_no_client(self):
        self.request.client = None
        application = self.validator._load_application("client_id", self.request)
        self.assertEqual(application, self.application)

    def test_load_application_uses_cached_when_request_has_valid_client_matching_client_id(self):
        self.request.client = self.application
        application = self.validator._load_application("client_id", self.request)
        self.assertIs(application, self.application)
        self.assertIs(self.request.client, self.application)

    def test_load_application_succeeds_when_request_has_invalid_client_valid_client_id(self):
        self.request.client = "invalid_client"
        application = self.validator._load_application("client_id", self.request)
        self.assertEqual(application, self.application)
        self.assertEqual(self.request.client, self.application)

    def test_load_application_overwrites_client_on_client_id_mismatch(self):
        another_application = Application.objects.create(
            client_id="another_client_id",
            client_secret=CLEARTEXT_SECRET,
            user=self.user,
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_PASSWORD,
        )
        self.request.client = another_application
        application = self.validator._load_application("client_id", self.request)
        self.assertEqual(application, self.application)
        self.assertEqual(self.request.client, self.application)
        another_application.delete()

    @mock.patch.object(Application, "is_usable")
    def test_load_application_returns_none_when_client_not_usable_cached(self, mock_is_usable):
        mock_is_usable.return_value = False
        self.request.client = self.application
        application = self.validator._load_application("client_id", self.request)
        self.assertIsNone(application)
        self.assertIsNone(self.request.client)

    @mock.patch.object(Application, "is_usable")
    def test_load_application_returns_none_when_client_not_usable_db_lookup(self, mock_is_usable):
        mock_is_usable.return_value = False
        self.request.client = None
        application = self.validator._load_application("client_id", self.request)
        self.assertIsNone(application)
        self.assertIsNone(self.request.client)

    @mock.patch.object(Application._default_manager, "get")
    def test_load_application_returns_none_for_client_id_containing_nul_byte(self, mock_get):
        """
        Regression test for
        https://github.com/django-oauth/django-oauth-toolkit/issues/1006

        Some database backends (e.g. PostgreSQL) raise ValueError
        rather than executing the query at all when a string
        parameter contains a NUL (0x00) byte. A client_id containing
        one can never match a real Application, so this must return
        None (same as "not found") instead of letting the ValueError
        propagate into a 500 error.

        The manager lookup is mocked to raise ValueError so the test is
        backend-agnostic: SQLite (the default test backend) tolerates a
        NUL byte and simply returns "not found", so without the mock this
        would pass even against the unfixed code.
        """
        mock_get.side_effect = ValueError("A string literal cannot contain NUL (0x00) characters.")
        self.request.client = None
        application = self.validator._load_application("client_id\x00", self.request)
        self.assertIsNone(application)
        self.assertIsNone(self.request.client)

    @mock.patch("oauth2_provider.oauth2_validators.authenticate")
    def test_validate_user_returns_false_for_username_containing_nul_byte(self, mock_authenticate):
        """
        Regression test for
        https://github.com/django-oauth/django-oauth-toolkit/issues/1006

        Some database backends (e.g. PostgreSQL) raise ValueError from
        within Django's own authenticate() when a username contains a
        NUL (0x00) byte, rather than the usual "no matching user"
        outcome. A username containing one can never match a real
        user, so this must return False (authentication failed)
        instead of letting the ValueError propagate into a 500 error.

        authenticate() is mocked to raise ValueError so the test is
        backend-agnostic: SQLite (the default test backend) tolerates a
        NUL byte and simply returns None, so without the mock this would
        pass even against the unfixed code.
        """
        mock_authenticate.side_effect = ValueError("A string literal cannot contain NUL (0x00) characters.")
        oauthlib_request = Request("/o/token/")
        oauthlib_request.decoded_body = []
        result = self.validator.validate_user(
            "someuser\x00", "somepassword", self.application, oauthlib_request
        )
        self.assertFalse(result)

    @mock.patch("oauth2_provider.oauth2_validators.authenticate")
    def test_validate_user_reraises_unrelated_value_error(self, mock_authenticate):
        """
        A ValueError that is not caused by a NUL byte in the username
        (e.g. raised by a custom authentication backend for an unrelated
        reason) must propagate rather than being silently swallowed as a
        failed authentication.
        """
        mock_authenticate.side_effect = ValueError("unrelated backend error")
        oauthlib_request = Request("/o/token/")
        oauthlib_request.decoded_body = []
        with self.assertRaises(ValueError):
            self.validator.validate_user("someuser", "somepassword", self.application, oauthlib_request)

    def test_rotate_refresh_token__is_true(self):
        self.assertTrue(self.validator.rotate_refresh_token(mock.MagicMock()))

    def test_validate_refresh_token_with_long_token(self):
        long_token = "x" * 500
        access_token = AccessToken.objects.create(
            user=self.user,
            token="12345678901",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
        )
        RefreshToken.objects.create(
            user=self.user,
            token=long_token,
            application=self.application,
            access_token=access_token,
        )
        request = mock.MagicMock(wraps=Request)

        self.assertTrue(self.validator.validate_refresh_token(long_token, self.application, request))
        self.assertEqual(request.user, self.user)
        self.assertEqual(request.refresh_token, long_token)

    def test_validate_refresh_token_with_unknown_token(self):
        request = mock.MagicMock(wraps=Request)
        self.assertFalse(self.validator.validate_refresh_token("unknown", self.application, request))

    def test_revoke_token_with_long_refresh_token(self):
        long_token = "x" * 500
        refresh_token = RefreshToken.objects.create(
            user=self.user,
            token=long_token,
            application=self.application,
        )

        # revoke_token runs after client authentication, so request.client is the
        # authenticated (owning) application; see RFC 7009 §2.1 client-ownership check.
        request = mock.MagicMock(wraps=Request)
        request.client = self.application
        self.validator.revoke_token(long_token, "refresh_token", request)

        refresh_token.refresh_from_db()
        self.assertIsNotNone(refresh_token.revoked)

    def test_validate_refresh_token_rejects_revoked_token_that_was_not_superseded(self):
        # A token revoked deliberately (/revoke/, the admin, RP-initiated logout) was never
        # consumed to mint a successor access token, so the grace window must not shield it:
        # "the token cannot be used again after the revocation" (RFC 7009 section 2.1).
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        token = "repudiated-refresh-token"
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            revoked=timezone.now(),
        )
        request = mock.MagicMock(wraps=Request)

        self.assertFalse(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_accepts_revoked_token_superseded_by_rotation(self):
        # The counterpart: a token the rotation superseded still owns the access token it
        # minted, which is what the grace window exists to shield -- a client that retried
        # because it never received the rotated response.
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        token = "superseded-refresh-token"
        refresh_token = RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            revoked=timezone.now(),
        )
        AccessToken.objects.create(
            user=self.user,
            token="superseded-successor-access-token",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
            source_refresh_token=refresh_token,
        )
        request = mock.MagicMock(wraps=Request)

        self.assertTrue(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_rejects_orphan_without_access_token(self):
        # A non-revoked refresh token whose access token was deleted out of band is an
        # orphan (access_token is SET_NULL). There is nothing left to refresh against, so
        # validation rejects it rather than letting it re-mint an access token (#746).
        token = "orphaned-refresh-token"
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            access_token=None,
        )
        request = mock.MagicMock(wraps=Request)
        self.assertFalse(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_rejects_token_past_expire_seconds(self):
        # REFRESH_TOKEN_EXPIRE_SECONDS is enforced at validation time, not just by
        # clear_expired cleanup (#746). Idle semantics: the deadline is the access token's
        # expiry plus REFRESH_TOKEN_EXPIRE_SECONDS.
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = 3600
        token = "expired-refresh-token"
        access_token = AccessToken.objects.create(
            user=self.user,
            token="long-expired-access-token",
            application=self.application,
            expires=timezone.now() - datetime.timedelta(hours=2),
        )
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            access_token=access_token,
        )
        request = mock.MagicMock(wraps=Request)
        self.assertFalse(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_accepts_token_within_expire_seconds(self):
        # The access token expired only recently, so the refresh token is still within its
        # REFRESH_TOKEN_EXPIRE_SECONDS idle window and must be accepted.
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = 3600
        token = "fresh-refresh-token"
        access_token = AccessToken.objects.create(
            user=self.user,
            token="recently-expired-access-token",
            application=self.application,
            expires=timezone.now() - datetime.timedelta(minutes=1),
        )
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            access_token=access_token,
        )
        request = mock.MagicMock(wraps=Request)
        self.assertTrue(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_rejects_token_at_expiry_boundary(self):
        # At exactly access_token.expires + REFRESH_TOKEN_EXPIRE_SECONDS the token is
        # expired, matching AccessToken.is_expired() (``now >= expires``).
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = 3600
        frozen_now = timezone.now()
        token = "boundary-refresh-token"
        access_token = AccessToken.objects.create(
            user=self.user,
            token="boundary-access-token",
            application=self.application,
            expires=frozen_now - datetime.timedelta(seconds=3600),
        )
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            access_token=access_token,
        )
        request = mock.MagicMock(wraps=Request)
        with mock.patch("oauth2_provider.oauth2_validators.timezone.now", return_value=frozen_now):
            self.assertFalse(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_default_none_never_expires(self):
        # With REFRESH_TOKEN_EXPIRE_SECONDS unset (the default), age is not enforced even
        # for a long-expired access token, as long as the refresh token is still paired.
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = None
        token = "never-expires-refresh-token"
        access_token = AccessToken.objects.create(
            user=self.user,
            token="ancient-access-token",
            application=self.application,
            expires=timezone.now() - datetime.timedelta(days=365),
        )
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            access_token=access_token,
        )
        request = mock.MagicMock(wraps=Request)
        self.assertTrue(self.validator.validate_refresh_token(token, self.application, request))

    def test_validate_refresh_token_invalid_expire_seconds_raises(self):
        # A non-numeric REFRESH_TOKEN_EXPIRE_SECONDS is a misconfiguration. Validation
        # surfaces it as ImproperlyConfigured -- the same way clear_expired() does -- rather
        # than raising an opaque TypeError from timedelta().
        self.oauth2_settings.REFRESH_TOKEN_EXPIRE_SECONDS = "not-a-number"
        token = "misconfigured-expire-refresh-token"
        access_token = AccessToken.objects.create(
            user=self.user,
            token="misconfigured-expire-access-token",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
        )
        RefreshToken.objects.create(
            user=self.user,
            token=token,
            application=self.application,
            access_token=access_token,
        )
        request = mock.MagicMock(wraps=Request)
        with self.assertRaises(ImproperlyConfigured):
            self.validator.validate_refresh_token(token, self.application, request)

    def test_revoke_access_token_also_revokes_bound_refresh_token(self):
        # RFC 7009 §2.1: revoking an access token also revokes its bound refresh token, so
        # the refresh token cannot re-mint an access token (and is not left an active
        # orphan). See #746.
        access_token = AccessToken.objects.create(
            user=self.user,
            token="revoke-me-access-token",
            application=self.application,
            expires=timezone.now() + datetime.timedelta(days=1),
        )
        refresh_token = RefreshToken.objects.create(
            user=self.user,
            token="bound-refresh-token",
            application=self.application,
            access_token=access_token,
        )

        request = mock.MagicMock(wraps=Request)
        request.client = self.application
        self.validator.revoke_token(access_token.token, "access_token", request)

        self.assertFalse(
            AccessToken.objects.filter(pk=access_token.pk).exists(),
            "the access token itself must be revoked",
        )
        refresh_token.refresh_from_db()
        self.assertIsNotNone(
            refresh_token.revoked, "the bound refresh token must be revoked, not left an orphan"
        )

    def test_revoke_token_without_authenticated_client_is_noop(self):
        # RFC 7009 §2.1 client-ownership check: with no authenticated client on the
        # request there is nobody the token could have been "issued to," so revoke_token
        # must not revoke anything. In particular the early return must fire before the
        # queryset is built, so an application-less (NULL application) token is not matched
        # by an ``application_id=None`` filter.
        token = "unauthenticated-revoke-token"
        access_token = AccessToken.objects.create(
            token=token,
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
        )
        applicationless_token = AccessToken.objects.create(
            token="applicationless-token",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=None,
        )

        request = mock.MagicMock(wraps=Request)
        request.client = None
        # Revoke by the value of the NULL-application token: a naive ``application_id=None``
        # filter would match it; the early return must prevent that.
        self.validator.revoke_token("applicationless-token", "access_token", request)

        self.assertTrue(AccessToken.objects.filter(pk=access_token.pk).exists())
        self.assertTrue(AccessToken.objects.filter(pk=applicationless_token.pk).exists())

    def test_save_bearer_token__without_user__raises_fatal_client(self):
        token = {}

        with self.assertRaises(FatalClientError):
            self.validator.save_bearer_token(token, mock.MagicMock())

    def test_save_bearer_token__with_existing_tokens__does_not_create_new_tokens(self):
        rotate_token_function = mock.MagicMock()
        rotate_token_function.return_value = False
        self.validator.rotate_refresh_token = rotate_token_function

        access_token = AccessToken.objects.create(
            token="123",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
        )
        refresh_token = RefreshToken.objects.create(
            access_token=access_token, token="abc", user=self.user, application=self.application
        )
        self.request.refresh_token_instance = refresh_token
        token = {
            "scope": "foo bar",
            "refresh_token": "abc",
            "access_token": "123",
        }

        self.assertEqual(1, RefreshToken.objects.count())
        self.assertEqual(1, AccessToken.objects.count())

        self.validator.save_bearer_token(token, self.request)

        self.assertEqual(1, RefreshToken.objects.count())
        self.assertEqual(1, AccessToken.objects.count())

    def test_save_bearer_token__checks_to_rotate_tokens(self):
        rotate_token_function = mock.MagicMock()
        rotate_token_function.return_value = False
        self.validator.rotate_refresh_token = rotate_token_function

        access_token = AccessToken.objects.create(
            token="123",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
        )
        refresh_token = RefreshToken.objects.create(
            access_token=access_token, token="abc", user=self.user, application=self.application
        )
        self.request.refresh_token_instance = refresh_token
        token = {
            "scope": "foo bar",
            "refresh_token": "abc",
            "access_token": "123",
        }

        self.validator.save_bearer_token(token, self.request)
        rotate_token_function.assert_called_once_with(self.request)

    def test_save_bearer_token__with_new_token__creates_new_tokens(self):
        token = {
            "scope": "foo bar",
            "refresh_token": "abc",
            "access_token": "123",
        }

        self.assertEqual(0, RefreshToken.objects.count())
        self.assertEqual(0, AccessToken.objects.count())

        self.validator.save_bearer_token(token, self.request)

        self.assertEqual(1, RefreshToken.objects.count())
        self.assertEqual(1, AccessToken.objects.count())

    def test_save_bearer_token__with_new_token_equal_to_existing_token__fails_the_grant(self):
        # Rotation mints a fresh value and a non-rotating refresh reuses the existing row,
        # so a rotated token that collides with a stored one means REFRESH_TOKEN_GENERATOR
        # is broken. That is a failed grant, not a 500 -- and the atomic block around
        # save_bearer_token rolls back, so the old pair is left untouched (#1816).
        access_token = AccessToken.objects.create(
            token="123",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
        )
        refresh_token = RefreshToken.objects.create(
            access_token=access_token, token="abc", user=self.user, application=self.application
        )

        self.request.refresh_token_instance = refresh_token

        token = {
            "scope": "foo bar",
            "refresh_token": "abc",
            "access_token": "123",
        }
        # A real oauthlib Request: InvalidGrantError reads redirect_uri/client_id/state off
        # it to build the error response, which the class-wrapping MagicMock cannot supply.
        request = Request("/token", http_method="POST")
        request.user = self.user
        request.client = self.application
        request.refresh_token_instance = refresh_token

        with self.assertRaises(rfc6749_errors.InvalidGrantError):
            self.validator.save_bearer_token(token, request)

        refresh_token.refresh_from_db()
        self.assertIsNone(refresh_token.revoked)
        self.assertEqual(1, RefreshToken.objects.count())
        self.assertEqual(1, AccessToken.objects.count())

    def test_save_bearer_token__rotating_a_refresh_token_that_minted_no_access_token(self):
        # The previously issued access token is looked up by the OneToOne via get()
        access_token = AccessToken.objects.create(
            token="123",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
        )
        refresh_token = RefreshToken.objects.create(
            access_token=access_token, token="abc", user=self.user, application=self.application
        )
        self.assertFalse(AccessToken.objects.filter(source_refresh_token=refresh_token).exists())

        self.request.refresh_token_instance = refresh_token
        token = {
            "scope": "foo bar",
            "refresh_token": "rotated-refresh-token",
            "access_token": "rotated-access-token",
        }

        self.validator.save_bearer_token(token, self.request)

        self.assertEqual(token["access_token"], "rotated-access-token")
        self.assertEqual(token["refresh_token"], "rotated-refresh-token")
        self.assertTrue(AccessToken.objects.filter(token="rotated-access-token").exists())

    def test_save_bearer_token__rotating_a_refresh_token_within_the_grace_period(self):
        # the refresh token created a new token, so the lookup
        # finds it and the grace window replays that pair instead of creating a new one.
        self.oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS = 120
        refresh_token = RefreshToken.objects.create(token="abc", user=self.user, application=self.application)
        successor_access_token = AccessToken.objects.create(
            token="successor-access-token",
            user=self.user,
            scope="foo bar",
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
            source_refresh_token=refresh_token,
        )
        successor_refresh_token = RefreshToken.objects.create(
            access_token=successor_access_token,
            token="successor-refresh-token",
            user=self.user,
            application=self.application,
        )

        self.request.refresh_token_instance = refresh_token
        token = {
            "scope": "foo bar",
            "refresh_token": "rotated-refresh-token",
            "access_token": "rotated-access-token",
        }

        self.validator.save_bearer_token(token, self.request)

        self.assertEqual(token["access_token"], successor_access_token.token)
        self.assertEqual(token["refresh_token"], successor_refresh_token.token)
        self.assertFalse(AccessToken.objects.filter(token="rotated-access-token").exists())

    def test_save_bearer_token__with_no_refresh_token__creates_new_access_token_only(self):
        token = {
            "scope": "foo bar",
            "access_token": "123",
        }

        self.validator.save_bearer_token(token, self.request)

        self.assertEqual(0, RefreshToken.objects.count())
        self.assertEqual(1, AccessToken.objects.count())

    def test_save_bearer_token__with_new_token__calls_methods_to_create_access_and_refresh_tokens(self):
        token = {
            "scope": "foo bar",
            "refresh_token": "abc",
            "access_token": "123",
        }
        # Mock private methods to create access and refresh tokens
        create_access_token_mock = mock.MagicMock()
        create_refresh_token_mock = mock.MagicMock()
        self.validator._create_refresh_token = create_refresh_token_mock
        self.validator._create_access_token = create_access_token_mock

        self.validator.save_bearer_token(token, self.request)

        assert create_access_token_mock.call_count == 1
        assert create_refresh_token_mock.call_count == 1

    def test_get_or_create_user_from_content(self):
        content = {"username": "test_user"}
        UserModel.objects.filter(username=content["username"]).delete()
        user = self.validator.get_or_create_user_from_content(content)

        self.assertIsNotNone(user)
        self.assertEqual(content["username"], user.username)

    def test_validate_user_uses_default_build_http_request(self):
        password = secrets.token_hex(16)
        request = mock.MagicMock(
            wraps=Request,
            uri="/",
            http_method="POST",
            decoded_body=[("username", self.user.username), ("password", password)],
            headers={"Authorization": "Basic 123456"},
        )
        with mock.patch("oauth2_provider.oauth2_validators.authenticate") as mock_authenticate:
            mock_authenticate.return_value = self.user
            success = self.validator.validate_user(self.user.username, password, self.application, request)
        self.assertTrue(success)
        self.assertEqual(request.user, self.user, "Successfully authenticated user is set to the request")
        # authenticate() should receive a Django HttpRequest built from the oauthlib
        # request, with the key attributes copied over.
        built_request = mock_authenticate.call_args.args[0]
        self.assertIsInstance(built_request, HttpRequest)
        self.assertEqual(built_request.path, request.uri)
        self.assertEqual(built_request.method, request.http_method)
        self.assertEqual(built_request.META, request.headers)
        call_with_original_request = mock.call(request, username=self.user.username, password=password)
        self.assertNotIn(
            call_with_original_request,
            mock_authenticate.mock_calls,
            "The request should not be passed directly to the authenticate method",
        )

    def test_validate_user_with_overridden_build_http_request(self):
        copy_of_request = HttpRequest()

        class TestOAuth2Validator(OAuth2Validator):
            def build_http_request(self, request):
                return copy_of_request

        validator = TestOAuth2Validator()
        password = secrets.token_hex(16)
        request = mock.MagicMock(wraps=Request)
        with mock.patch("oauth2_provider.oauth2_validators.authenticate") as mock_authenticate:
            mock_authenticate.return_value = self.user
            success = validator.validate_user(self.user.username, password, self.application, request)
        self.assertTrue(success)
        self.assertEqual(request.user, self.user, "Successfully authenticated user is set to the request")
        # Check that overridden method is called and the request is passed to the authenticate method
        mock_authenticate.assert_called_once_with(
            copy_of_request, username=self.user.username, password=password
        )


class TestOAuth2ValidatorProvidesErrorData(TransactionTestCase):
    """These test cases check that the recommended error codes are returned
    when token authentication fails.

    RFC-6750: https://rfc-editor.org/rfc/rfc6750.html

    > If the protected resource request does not include authentication
    > credentials or does not contain an access token that enables access
    > to the protected resource, the resource server MUST include the HTTP
    > "WWW-Authenticate" response header field[.]
    >
    > ...
    >
    > If the request lacks any authentication information..., the
    > resource server SHOULD NOT include an error code or other error
    > information.
    >
    > ...
    >
    > If the protected resource request included an access token and failed
    > authentication, the resource server SHOULD include the "error"
    > attribute to provide the client with the reason why the access
    > request was declined.

    See https://rfc-editor.org/rfc/rfc6750.html#section-3.1 for the allowed error
    codes.
    """

    def setUp(self):
        self.user = UserModel.objects.create_user(
            "user",
            "test@example.com",
            "123456",
        )
        self.request = mock.MagicMock(wraps=Request)
        self.request.user = self.user
        self.request.grant_type = "not client"
        self.validator = OAuth2Validator()
        self.application = Application.objects.create(
            client_id="client_id",
            client_secret=CLEARTEXT_SECRET,
            user=self.user,
            client_type=Application.CLIENT_PUBLIC,
            authorization_grant_type=Application.GRANT_PASSWORD,
        )
        self.request.client = self.application

    def test_validate_bearer_token_does_not_add_error_when_no_token_is_provided(self):
        self.assertFalse(self.validator.validate_bearer_token(None, ["dolphin"], self.request))
        with self.assertRaises(AttributeError):
            self.request.oauth2_error

    def test_validate_bearer_token_adds_error_to_the_request_when_an_invalid_token_is_provided(self):
        access_token = mock.MagicMock(token="some_invalid_token")
        self.assertFalse(
            self.validator.validate_bearer_token(
                access_token.token,
                [],
                self.request,
            )
        )
        self.assertDictEqual(
            self.request.oauth2_error,
            {
                "error": "invalid_token",
                "error_description": "The access token is invalid.",
            },
        )

    def test_validate_bearer_token_adds_error_to_the_request_when_an_expired_token_is_provided(self):
        access_token = AccessToken.objects.create(
            token="some_valid_token",
            user=self.user,
            expires=timezone.now() - datetime.timedelta(seconds=1),
            application=self.application,
        )
        self.assertFalse(
            self.validator.validate_bearer_token(
                access_token.token,
                [],
                self.request,
            )
        )
        self.assertDictEqual(
            self.request.oauth2_error,
            {
                "error": "invalid_token",
                "error_description": "The access token has expired.",
            },
        )

    def test_validate_bearer_token_rejects_token_when_application_not_usable(self):
        """
        A valid token whose application is no longer usable must be rejected with
        an ``invalid_token`` error, mirroring the ``is_usable()`` check the
        issuance path performs in ``_load_application``. Regression test for #1260.
        """
        access_token = AccessToken.objects.create(
            token="usable_check_token",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
            scope="read",
        )
        with mock.patch.object(Application, "is_usable", return_value=False):
            self.assertFalse(
                self.validator.validate_bearer_token(
                    access_token.token,
                    ["read"],
                    self.request,
                )
            )
        self.assertDictEqual(
            self.request.oauth2_error,
            {
                "error": "invalid_token",
                "error_description": "The access token is invalid.",
            },
        )

    def test_validate_bearer_token_accepts_token_when_application_usable(self):
        """
        The default ``is_usable()`` returns True, so the added check is a no-op
        for a valid token and it still validates. Guards against #1260's fix
        rejecting ordinary tokens.
        """
        access_token = AccessToken.objects.create(
            token="usable_check_token_ok",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            application=self.application,
            scope="read",
        )
        self.assertTrue(
            self.validator.validate_bearer_token(
                access_token.token,
                ["read"],
                self.request,
            )
        )

    def test_validate_bearer_token_adds_error_to_the_request_when_a_valid_token_has_insufficient_scope(self):
        access_token = AccessToken.objects.create(
            token="some_valid_token",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=1),
            application=self.application,
        )
        self.assertFalse(
            self.validator.validate_bearer_token(
                access_token.token,
                ["some_extra_scope"],
                self.request,
            )
        )
        self.assertDictEqual(
            self.request.oauth2_error,
            {
                "error": "insufficient_scope",
                "error_description": "The access token is valid but does not have enough scope.",
            },
        )

    def test_validate_bearer_token_adds_error_to_the_request_when_a_invalid_custom_token_is_provided(self):
        access_token = AccessToken.objects.create(
            token="some_valid_token",
            user=self.user,
            expires=timezone.now() + datetime.timedelta(seconds=1),
            application=self.application,
        )
        with always_invalid_token():
            self.assertFalse(
                self.validator.validate_bearer_token(
                    access_token.token,
                    [],
                    self.request,
                )
            )
        self.assertDictEqual(
            self.request.oauth2_error,
            {
                "error": "invalid_token",
            },
        )


class TestOAuth2ValidatorErrorResourceToken(TestCase):
    """The following tests check logger information when response from oauth2
    is unsuccessful.
    """

    @classmethod
    def setUpTestData(cls):
        cls.token = "test_token"
        cls.introspection_url = "http://example.com/token/introspection/"
        cls.introspection_token = "test_introspection_token"
        cls.validator = OAuth2Validator()

    def test_response_when_auth_server_response_not_200(self):
        """
        A non-200 introspection response is an ordinary response, not an exception: it is
        logged as a warning, without the ``NoneType: None`` tail ``log.exception()`` appends
        when there is no active exception to attach.
        """
        mock_response = requests.Response()
        mock_response.status_code = 404
        mock_response.reason = "Not Found"
        with mock.patch("requests.post") as mock_post:
            mock_post.return_value = mock_response
            with self.assertLogs(logger="oauth2_provider") as mock_log:
                self.validator._get_token_from_authentication_server(
                    self.token, self.introspection_url, self.introspection_token, None
                )
                self.assertEqual(
                    [
                        "WARNING:oauth2_provider:Introspection: Failed to get a valid response "
                        "from authentication server. Status code: 404, Reason: Not Found."
                    ],
                    mock_log.output,
                )

    def test_response_when_auth_server_response_not_200_inside_except_block(self):
        """
        The non-200 branch must not borrow the traceback of an unrelated exception the caller
        happens to be handling further up the stack.
        """
        mock_response = requests.Response()
        mock_response.status_code = 503
        mock_response.reason = "Service Unavailable"
        with mock.patch("requests.post") as mock_post:
            mock_post.return_value = mock_response
            try:
                raise ValueError("unrelated caller failure")
            except ValueError:
                with self.assertLogs(logger="oauth2_provider") as mock_log:
                    self.validator._get_token_from_authentication_server(
                        self.token, self.introspection_url, self.introspection_token, None
                    )
        self.assertEqual(
            [
                "WARNING:oauth2_provider:Introspection: Failed to get a valid response from "
                "authentication server. Status code: 503, Reason: Service Unavailable."
            ],
            mock_log.output,
        )
        self.assertNotIn("unrelated caller failure", "\n".join(mock_log.output))
        self.assertNotIn("Traceback", "\n".join(mock_log.output))

    def test_inactive_token_returns_none(self):
        """
        An introspection response reporting an inactive token yields no access token.
        """
        mock_response = requests.Response()
        mock_response.status_code = 200
        mock_response._content = b'{"active": false}'
        with mock.patch("requests.post") as mock_post:
            mock_post.return_value = mock_response
            access_token = self.validator._get_token_from_authentication_server(
                self.token, self.introspection_url, self.introspection_token, None
            )
        self.assertIsNone(access_token)

    def test_response_without_active_claim_returns_none(self):
        """
        An introspection response with no ``active`` member at all yields no access token.
        """
        mock_response = requests.Response()
        mock_response.status_code = 200
        mock_response._content = b'{"scope": "read write"}'
        with mock.patch("requests.post") as mock_post:
            mock_post.return_value = mock_response
            access_token = self.validator._get_token_from_authentication_server(
                self.token, self.introspection_url, self.introspection_token, None
            )
        self.assertIsNone(access_token)


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_oidc_endpoint_generation(oauth2_settings, rf):
    oauth2_settings.OIDC_ISS_ENDPOINT = ""
    django_request = rf.get("/")
    request = Request("/", headers=django_request.META)
    validator = OAuth2Validator()
    oidc_issuer_endpoint = validator.get_oidc_issuer_endpoint(request)
    assert oidc_issuer_endpoint == "http://testserver/o"


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_oidc_endpoint_generation_ssl(oauth2_settings, rf, settings):
    oauth2_settings.OIDC_ISS_ENDPOINT = ""
    django_request = rf.get("/", secure=True)
    # Calling the settings method with a django https request should generate a https url
    oidc_issuer_endpoint = oauth2_settings.oidc_issuer(django_request)
    assert oidc_issuer_endpoint == "https://testserver/o"

    # Should also work with an oauthlib request (via validator)
    core = get_oauthlib_core()
    uri, http_method, body, headers = core._extract_params(django_request)
    request = Request(uri=uri, http_method=http_method, body=body, headers=headers)
    validator = OAuth2Validator()
    oidc_issuer_endpoint = validator.get_oidc_issuer_endpoint(request)
    assert oidc_issuer_endpoint == "https://testserver/o"


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_get_jwt_bearer_token(oauth2_settings, mocker):
    # oauthlib instructs us to make get_jwt_bearer_token call get_id_token
    request = mocker.MagicMock(wraps=Request)
    validator = OAuth2Validator()
    mock_get_id_token = mocker.patch.object(validator, "get_id_token")
    validator.get_jwt_bearer_token(None, None, request)
    assert mock_get_id_token.call_count == 1
    assert mock_get_id_token.call_args[0] == (None, None, request)
    assert mock_get_id_token.call_args[1] == {}


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_expired_jwt(oauth2_settings, mocker, oidc_tokens):
    mocker.patch("oauth2_provider.oauth2_validators.jwt.JWT", side_effect=jwt.JWTExpired)
    validator = OAuth2Validator()
    status = validator.validate_id_token(oidc_tokens.id_token, ["openid"], mocker.sentinel.request)
    assert status is False


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_no_token(oauth2_settings, mocker):
    validator = OAuth2Validator()
    status = validator.validate_id_token("", ["openid"], mocker.sentinel.request)
    assert status is False


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_app_removed(oauth2_settings, mocker, oidc_tokens):
    oidc_tokens.application.delete()
    validator = OAuth2Validator()
    status = validator.validate_id_token(oidc_tokens.id_token, ["openid"], mocker.sentinel.request)
    assert status is False


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_bad_token_no_aud(oauth2_settings, mocker, oidc_key):
    token = jwt.JWT(header=json.dumps({"alg": "RS256"}), claims=json.dumps({"bad": "token"}))
    token.make_signed_token(oidc_key)
    validator = OAuth2Validator()
    status = validator.validate_id_token(token.serialize(), ["openid"], mocker.sentinel.request)
    assert status is False


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
@pytest.mark.parametrize("token", MALFORMED_JWTS.values(), ids=MALFORMED_JWTS.keys())
def test_validate_jwt_bearer_token_malformed(oauth2_settings, mocker, token):
    # A malformed bearer token is an invalid token, not an unhandled error (#1949).
    validator = OAuth2Validator()
    assert validator._get_key_for_token(token) is None
    assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_jwt_bearer_token_json_serialization_payload_not_a_string(oauth2_settings, mocker):
    # A JSON serialization whose protected header sets "b64": false keeps the payload as the
    # JSON value that was sent rather than the bytes it encodes, so it need not be a string.
    # Only a string is left to parse as claims, and anything else rejects the token (#1974).
    token = _json_serialization({"alg": "HS256", "b64": False}, 5)
    validator = OAuth2Validator()
    assert _peek_unverified_claims(token) is None
    assert validator._get_key_for_token(token) is None
    assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_jwt_bearer_token_json_serialization_string_payload(oauth2_settings, mocker, application):
    # The token in the issue's reproduction: with "b64": false the payload is the JSON text that
    # was sent, so it has to be encoded before it is parsed. Without that, `.decode` raises
    # AttributeError and the request ends in an error (#1974).
    claims = {"aud": application.client_id}
    token = _json_serialization({"alg": "HS256", "b64": False}, json.dumps(claims))
    validator = OAuth2Validator()
    assert _peek_unverified_claims(token) == claims
    assert validator._get_key_for_token(token) is not None
    assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False


def test_is_usable_audience_caps_the_number_of_members():
    # The cap is what keeps a token from handing an arbitrarily long `IN` list to the database,
    # so the lookup depends on the boundary either side of it (#1974).
    audience = [f"client-id-{i}" for i in range(_MAX_AUDIENCES)]
    assert _is_usable_audience(audience) is True
    assert _is_usable_audience([*audience, "client-id-one-too-many"]) is False


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_jwt_bearer_token_audience_list_too_long(oauth2_settings, mocker, django_assert_num_queries):
    # `aud` may be a list, and the client lookup it becomes carries a value per member. The cap
    # keeps a token that long from being looked up at all, so this holds on every backend:
    # unpatched, the lookup runs a query, and on SQLite it fails with "too many SQL variables"
    # for the 40,000 members the issue sent (#1974).
    audience = [f"client-id-{i}" for i in range(70000)]
    token = _unsigned_jws(json.dumps({"aud": audience}).encode())
    validator = OAuth2Validator()
    with django_assert_num_queries(0):
        assert validator._get_key_for_token(token) is None
    assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_jwt_bearer_token_non_uuid_jti(oauth2_settings, mocker, application, oidc_key):
    # `jti` is a UUID field and the signature covers it, so a signed token may carry anything in
    # it. One that does was not issued by this OP, and the lookup must reject it rather than
    # raise ValidationError out of the request (#1974).
    claims = json.dumps({"aud": application.client_id, "jti": "nope"})
    token = jwt.JWT(header=json.dumps({"alg": "RS256"}), claims=claims)
    token.make_signed_token(oidc_key)
    validator = OAuth2Validator()
    assert (
        validator.validate_jwt_bearer_token(token.serialize(), ["openid"], mocker.sentinel.request) is False
    )


def test_get_key_for_token_recursion_error(mocker):
    # How deep the JSON parser can go depends on the interpreter, and on Python 3.14 on the
    # thread's stack size, so `payload_nested_too_deep` may parse. Raised directly so the
    # `RecursionError` branch is covered whatever the limit. Only for the payload: jwcrypto
    # parses the header with `json.loads` too, and wraps any error there in `InvalidJWSObject`.
    token = unsigned_jws_for_audience("client-id")
    payload = json.dumps({"aud": "client-id"})
    loads = json.loads

    def overflow_on_payload(document, *args, **kwargs):
        if document == payload:
            raise RecursionError
        return loads(document, *args, **kwargs)

    mocker.patch("oauth2_provider.oauth2_validators.json.loads", side_effect=overflow_on_payload)
    assert OAuth2Validator()._get_key_for_token(token) is None


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
@pytest.mark.parametrize("algorithm", ["", "HS256"], ids=["no_algorithm", "hs256_hashed_secret"])
def test_validate_jwt_bearer_token_application_without_signing_key(
    oauth2_settings, mocker, application, algorithm, caplog
):
    # `aud` only has to be a client_id, which is public. When that application signs no ID
    # Tokens, `jwk_key` raises ImproperlyConfigured: the token is invalid, not a 500 (#1949).
    Application.objects.filter(pk=application.pk).update(algorithm=algorithm)
    token = unsigned_jws_for_audience(application.client_id)
    validator = OAuth2Validator()
    with caplog.at_level(logging.DEBUG, logger="oauth2_provider"):
        assert validator._get_key_for_token(token) is None
        assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False
    # This is how the application is set up, not a server misconfiguration: nothing above debug.
    assert [r.levelno for r in caplog.records] == [logging.DEBUG, logging.DEBUG]


def _private_key_pem(key, encryption) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    ).decode()


def _encrypted_rsa_private_key() -> str:
    key = serialization.load_pem_private_key(
        presets.OIDC_SETTINGS_RW["OIDC_RSA_PRIVATE_KEY"].encode(), password=None
    )
    return _private_key_pem(key, serialization.BestAvailableEncryption(b"secret"))


def _dsa_private_key() -> str:
    return _private_key_pem(dsa.generate_private_key(1024), serialization.NoEncryption())


# What `Application.jwk_key` raises for each: ImproperlyConfigured when the setting is unset,
# ValueError when it is not a PEM private key, TypeError when the key is encrypted, and a
# JWException when it is a key jwcrypto does not handle.
UNUSABLE_RSA_PRIVATE_KEYS = {
    "unset": lambda: "",
    "blank": lambda: " ",
    "not_pem": lambda: "not a pem",
    "truncated_pem": lambda: "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
    "not_a_private_key": lambda: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
    "encrypted": _encrypted_rsa_private_key,
    "dsa": _dsa_private_key,
}
UNUSABLE_RSA_PRIVATE_KEY_ERRORS = {
    "unset": ImproperlyConfigured,
    "blank": ValueError,
    "not_pem": ValueError,
    "truncated_pem": ValueError,
    "not_a_private_key": ValueError,
    "encrypted": TypeError,
    "dsa": JWException,
}


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
@pytest.mark.parametrize("case", UNUSABLE_RSA_PRIVATE_KEYS)
def test_validate_jwt_bearer_token_rs256_without_usable_private_key(
    oauth2_settings, mocker, application, caplog, case
):
    # An RS256 application on a server whose OIDC_RSA_PRIVATE_KEY is unset or is not a usable
    # key. The token cannot be verified, so it is rejected (not a 500), and the misconfiguration
    # is logged as an error so that it does not look like clients sending bad tokens.
    oauth2_settings.OIDC_RSA_PRIVATE_KEY = UNUSABLE_RSA_PRIVATE_KEYS[case]()
    # The premise: this is the error the application raises for this key.
    with pytest.raises(UNUSABLE_RSA_PRIVATE_KEY_ERRORS[case]):
        Application.objects.get(pk=application.pk).jwk_key
    token = unsigned_jws_for_audience(application.client_id)
    validator = OAuth2Validator()
    with caplog.at_level(logging.DEBUG, logger="oauth2_provider"):
        assert validator._get_key_for_token(token) is None
        assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 2
    for record in errors:
        assert application.client_id in record.getMessage()
        assert "OIDC_RSA_PRIVATE_KEY" in record.getMessage()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_issued_before_private_key_was_removed(
    oauth2_settings, mocker, oidc_tokens, caplog
):
    # How a server gets there: `Application.clean()` refuses RS256 without the key, so the key
    # was removed after the application was registered. A genuine ID Token issued before that
    # can no longer be verified. It is rejected and the reason is logged.
    validator = OAuth2Validator()
    assert validator.validate_id_token(oidc_tokens.id_token, ["openid"], mocker.sentinel.request) is True
    oauth2_settings.OIDC_RSA_PRIVATE_KEY = ""
    with caplog.at_level(logging.DEBUG, logger="oauth2_provider"):
        assert validator.validate_id_token(oidc_tokens.id_token, ["openid"], mocker.sentinel.request) is False
    (record,) = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert "OIDC_RSA_PRIVATE_KEY" in record.getMessage()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
@pytest.mark.parametrize("token", UNVERIFIABLE_TOKENS.values(), ids=UNVERIFIABLE_TOKENS.keys())
def test_validate_jwt_bearer_token_validator_override(oauth2_settings, mocker, token):
    # A subclass that overrides `_get_key_for_token` with the body it had before #1949 raises
    # on these. The token is rejected all the same, instead of the request ending in a 500.
    validator = KeyLookupBeforeIssue1949Validator()
    assert validator.validate_jwt_bearer_token(token, ["openid"], mocker.sentinel.request) is False


class KeyLookupWithoutAudienceValidator(OAuth2Validator):
    """An override that does not go by `aud`, and that raises on every token it is given."""

    def _get_key_for_token(self, token):
        raise ValueError("this lookup failed")


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_validator_override_that_raises(oauth2_settings, mocker, caplog):
    # A token without `aud` is still handed to an override, which may go by another claim.
    # Whatever the override raises on it rejects the token.
    token = unsigned_jws_for_audience("ignored").split(".")
    token[1] = "e30"  # base64url of `{}`
    validator = KeyLookupWithoutAudienceValidator()
    with caplog.at_level(logging.DEBUG, logger="oauth2_provider"):
        assert validator.validate_id_token(".".join(token), ["openid"], mocker.sentinel.request) is False
    (record,) = caplog.records
    assert record.levelno == logging.DEBUG
    assert "this lookup failed" in record.getMessage()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
@pytest.mark.parametrize("token", UNVERIFIABLE_TOKENS.values(), ids=UNVERIFIABLE_TOKENS.keys())
def test_validator_override_is_not_given_a_token_the_database_may_refuse(oauth2_settings, mocker, token):
    # PostgreSQL refuses a NUL in a lookup with DataError, which SQLite does not. An override
    # is not called at all for a token that does not parse or whose `aud` cannot name an
    # application, so that does not depend on the database.
    validator = KeyLookupBeforeIssue1949Validator()
    spy = mocker.spy(validator, "_get_client_by_audience")
    assert validator.validate_id_token(token, ["openid"], mocker.sentinel.request) is False
    spy.assert_not_called()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_validator_override_without_private_key(
    oauth2_settings, mocker, application, caplog
):
    # The override lets `jwk_key` raise ImproperlyConfigured. Rejected, and logged as an error.
    oauth2_settings.OIDC_RSA_PRIVATE_KEY = ""
    token = unsigned_jws_for_audience(application.client_id)
    validator = KeyLookupBeforeIssue1949Validator()
    with caplog.at_level(logging.DEBUG, logger="oauth2_provider"):
        assert validator.validate_id_token(token, ["openid"], mocker.sentinel.request) is False
    (record,) = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert "OIDC_RSA_PRIVATE_KEY" in record.getMessage()


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_validator_override_genuine_token(oauth2_settings, mocker, oidc_tokens):
    # The override still works for a genuine ID Token.
    validator = KeyLookupBeforeIssue1949Validator()
    assert validator.validate_id_token(oidc_tokens.id_token, ["openid"], mocker.sentinel.request) is True


@pytest.mark.django_db(databases="__all__")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_validate_id_token_json_serialization(oauth2_settings, mocker, application):
    # The peek parses the JSON serializations of a JWS, but `jwt.JWT` raises ValueError on them.
    token = unsigned_jws_for_audience(application.client_id, compact=False)
    validator = OAuth2Validator()
    assert validator._get_key_for_token(token) is not None
    assert validator.validate_id_token(token, ["openid"], mocker.sentinel.request) is False


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_get_id_token_dictionary_auth_time_naive_last_login_is_utc(oauth2_settings, rf):
    validator = OAuth2Validator()
    django_request = rf.get("/")
    request = Request("/", headers=django_request.META)
    request.scopes = ["openid"]
    request.client = mock.MagicMock()

    naive_last_login = datetime.datetime(2026, 1, 1, 12, 0, 0)
    request.user = mock.MagicMock(pk=1, last_login=naive_last_login)

    with timezone.override("Europe/Rome"):
        claims, _ = validator.get_id_token_dictionary(None, None, request)

    expected_auth_time = int(naive_last_login.replace(tzinfo=datetime.timezone.utc).timestamp())
    assert claims["auth_time"] == expected_auth_time


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_get_id_token_dictionary_auth_time_last_login_none_falls_back_to_now(oauth2_settings, rf):
    validator = OAuth2Validator()
    django_request = rf.get("/")
    request = Request("/", headers=django_request.META)
    request.scopes = ["openid"]
    request.client = mock.MagicMock()
    request.user = mock.MagicMock(pk=1, last_login=None)

    frozen_now = datetime.datetime(2026, 1, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
    with mock.patch("oauth2_provider.oauth2_validators.timezone.now", return_value=frozen_now):
        claims, _ = validator.get_id_token_dictionary(None, None, request)

    assert claims["auth_time"] == int(frozen_now.timestamp())


@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
def test_get_id_token_dictionary_auth_time_naive_last_login_use_tz_false_uses_default_timezone(
    oauth2_settings, rf, settings
):
    settings.USE_TZ = False
    settings.TIME_ZONE = "Europe/Rome"

    validator = OAuth2Validator()
    django_request = rf.get("/")
    request = Request("/", headers=django_request.META)
    request.scopes = ["openid"]
    request.client = mock.MagicMock()

    naive_last_login = datetime.datetime(2026, 1, 1, 12, 0, 0)
    request.user = mock.MagicMock(pk=1, last_login=naive_last_login)

    claims, _ = validator.get_id_token_dictionary(None, None, request)

    expected_auth_time = int(
        timezone.make_aware(naive_last_login, timezone=timezone.get_default_timezone())
        .astimezone(datetime.timezone.utc)
        .timestamp()
    )
    assert claims["auth_time"] == expected_auth_time


@pytest.mark.django_db(databases="__all__")
def test_invalidate_authorization_token_returns_invalid_grant_error_when_grant_does_not_exist():
    client_id = "123"
    code = "12345"
    request = Request("/")
    assert Grant.objects.all().count() == 0
    with pytest.raises(rfc6749_errors.InvalidGrantError):
        validator = OAuth2Validator()
        validator.invalidate_authorization_code(client_id=client_id, code=code, request=request)


class TestAuthorizationCodeTransactionAtomicity(TransactionTestCase):
    """
    OAuth2Validator.save_bearer_token consumes the Grant inside the token transaction
    (#1968), so failed token writes leave the code unspent, failed consumption rolls back
    saved tokens, and concurrent exchanges of the same code yield at most one token.
    """

    def setUp(self):
        self.user = UserModel.objects.create_user("authcode_user", "auth@example.com", "123456")
        self.application = Application.objects.create(
            name="auth code app",
            client_id="auth_code_client",
            client_secret=CLEARTEXT_SECRET,
            user=self.user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            redirect_uris="https://example.org/callback",
        )
        self.validator = OAuth2Validator()

    def _create_grant(self, code="auth_code_1"):
        return Grant.objects.create(
            user=self.user,
            code=code,
            application=self.application,
            expires=timezone.now() + datetime.timedelta(seconds=60),
            redirect_uri="https://example.org/callback",
            scope="read",
        )

    def _auth_code_request(self, code="auth_code_1"):
        request = Request("/o/token/", http_method="POST")
        request.grant_type = "authorization_code"
        request.code = code
        request.client = self.application
        request.client_id = self.application.client_id
        request.user = self.user
        request.scopes = ["read"]
        return request

    def _token_payload(self, suffix="1"):
        return {
            "access_token": f"access_{suffix}",
            "refresh_token": f"refresh_{suffix}",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "read",
        }

    def test_failed_token_persistence_leaves_grant_intact(self):
        from django.db import IntegrityError

        grant = self._create_grant()
        request = self._auth_code_request(grant.code)

        with (
            mock.patch.object(OAuth2Validator, "_save_bearer_token", side_effect=IntegrityError("boom")),
            self.assertRaises(IntegrityError),
        ):
            self.validator.save_bearer_token(self._token_payload(), request)

        self.assertTrue(Grant.objects.filter(pk=grant.pk).exists())
        self.assertFalse(AccessToken.objects.exists())
        self.assertFalse(RefreshToken.objects.exists())

    def test_failed_grant_consumption_rolls_back_saved_tokens(self):
        from django.db import DatabaseError

        grant = self._create_grant()
        request = self._auth_code_request(grant.code)

        with (
            mock.patch.object(
                OAuth2Validator, "_consume_authorization_code", side_effect=DatabaseError("db lost")
            ),
            self.assertRaises(DatabaseError),
        ):
            self.validator.save_bearer_token(self._token_payload(), request)

        self.assertTrue(Grant.objects.filter(pk=grant.pk).exists())
        self.assertFalse(AccessToken.objects.exists())
        self.assertFalse(RefreshToken.objects.exists())

    def test_two_exchanges_of_same_code_yield_single_token(self):
        grant = self._create_grant()
        first_request = self._auth_code_request(grant.code)
        second_request = self._auth_code_request(grant.code)

        # First exchange commits tokens and consumes the grant; oauthlib's follow-up
        # invalidate_authorization_code call succeeds on the already-consumed marker.
        self.validator.save_bearer_token(self._token_payload("first"), first_request)
        self.validator.invalidate_authorization_code(self.application.client_id, grant.code, first_request)

        # Second exchange has passed pre-token validation concurrently, then hits
        # save_bearer_token: grant consumption fails and its token writes roll back.
        with self.assertRaises(rfc6749_errors.InvalidGrantError):
            self.validator.save_bearer_token(self._token_payload("second"), second_request)

        self.assertFalse(Grant.objects.filter(pk=grant.pk).exists())
        self.assertEqual(AccessToken.objects.count(), 1)
        self.assertEqual(RefreshToken.objects.count(), 1)
        self.assertEqual(AccessToken.objects.get().token, "access_first")

    def test_direct_invalidate_authorization_code_still_consumes_or_raises(self):
        grant = self._create_grant()
        request = Request("/")
        request.client = self.application

        self.validator.invalidate_authorization_code(self.application.client_id, grant.code, request)
        self.assertFalse(Grant.objects.filter(pk=grant.pk).exists())

        with self.assertRaises(rfc6749_errors.InvalidGrantError):
            self.validator.invalidate_authorization_code(self.application.client_id, grant.code, request)
