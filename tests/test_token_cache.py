"""Bearer token lookups kept in Django's cache (RESOURCE_SERVER_TOKEN_LOOKUP_CACHE_SECONDS, #1627)."""

import json
from datetime import timedelta
from unittest import mock

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache, caches
from django.core.serializers.json import DjangoJSONEncoder
from django.db import models, router, transaction
from django.http import HttpResponse, JsonResponse
from django.test import RequestFactory
from django.test.utils import isolate_apps, override_settings
from django.urls import include, path, reverse
from django.utils import timezone
from oauthlib.common import Request as OauthlibRequest
from rest_framework import permissions
from rest_framework.views import APIView

from oauth2_provider.contrib.rest_framework import OAuth2Authentication, TokenHasScope
from oauth2_provider.models import get_access_token_model, get_application_model, get_refresh_token_model
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.resource_server.middleware import OAuth2ExtraTokenMiddleware

from .common_testing import OAuth2ProviderTestCase as TestCase
from .common_testing import OAuth2ProviderTransactionTestCase as TransactionTestCase
from .utils import post_form


Application = get_application_model()
AccessToken = get_access_token_model()
RefreshToken = get_refresh_token_model()
UserModel = get_user_model()

CacheBackend = type(caches["default"])

# The multi-database settings keep the tokens outside "default".
TOKEN_DATABASE = router.db_for_write(AccessToken)

CLEARTEXT_SECRET = "1234567890abcdefghijklmnopqrstuvwxyz"
TOKEN = "cached-access-token"
CACHE_SETTINGS = {
    "RESOURCE_SERVER_TOKEN_LOOKUP_CACHE_SECONDS": 60,
    "SCOPES": {"read": "Read", "write": "Write"},
}


class WhoAmIView(APIView):
    authentication_classes = [OAuth2Authentication]
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        return JsonResponse(
            {
                "user": request.user.username,
                "application": request.auth.application.name,
                "scopes": sorted(request.auth.scopes),
            }
        )


class WriteView(WhoAmIView):
    permission_classes = [TokenHasScope]
    required_scopes = ["write"]


class TokenValueView(WhoAmIView):
    def get(self, request):
        return HttpResponse(request.auth.token)


urlpatterns = [
    path("o/", include("oauth2_provider.urls")),
    path("whoami/", WhoAmIView.as_view()),
    path("write/", WriteView.as_view()),
    path("token-value/", TokenValueView.as_view()),
]


class TokenCacheMixin:
    def setUp(self):
        super().setUp()
        cache.clear()
        self.addCleanup(cache.clear)
        self.user = UserModel.objects.create_user("resource_owner", "owner@example.com", "123456")
        self.application = Application.objects.create(
            name="Cached Application",
            redirect_uris="http://example.org",
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_AUTHORIZATION_CODE,
            client_secret=CLEARTEXT_SECRET,
        )
        self.access_token = self.create_token()

    def create_token(self, token=TOKEN, **kwargs):
        values = {
            "user": self.user,
            "application": self.application,
            "scope": "read",
            "expires": timezone.now() + timedelta(hours=1),
        }
        return AccessToken.objects.create(token=token, **{**values, **kwargs})

    def call_api(self, token=TOKEN, url="/whoami/"):
        return self.client.get(url, HTTP_AUTHORIZATION=f"Bearer {token}")

    def assertTokenQueries(self, num):
        return self.assertNumQueries(num, using=TOKEN_DATABASE)

    def assert_cached(self, token=TOKEN):
        """Get the token cached, and prove that it is: the API answers without a query."""
        self.assertEqual(self.call_api(token).status_code, 200)
        with self.assertTokenQueries(0):
            self.assertEqual(self.call_api(token).status_code, 200)

    def refresh(self, refresh_token="the-refresh-token"):
        response = post_form(
            self.client,
            reverse("oauth2_provider:token"),
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": self.application.client_id,
                "client_secret": CLEARTEXT_SECRET,
            },
        )
        self.assertEqual(response.status_code, 200)
        return json.loads(response.content)["access_token"]


@override_settings(ROOT_URLCONF=__name__)
@pytest.mark.nologinrequiredmiddleware
@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(CACHE_SETTINGS)
class TestTokenLookupCache(TokenCacheMixin, TestCase):
    def test_repeated_requests_do_not_query_the_database(self):
        with self.assertTokenQueries(1):
            first = self.call_api()
        with self.assertTokenQueries(0):
            second = self.call_api()

        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json(), first.json())
        self.assertEqual(
            second.json(),
            {"user": "resource_owner", "application": "Cached Application", "scopes": ["read"]},
        )

    def test_off_by_default(self):
        self.oauth2_settings.update({})

        for _ in range(2):
            with self.assertTokenQueries(1):
                self.assertEqual(self.call_api().status_code, 200)

    def test_extra_token_middleware_uses_the_cache(self):
        middleware = OAuth2ExtraTokenMiddleware(lambda request: HttpResponse())
        requests = [RequestFactory().get("/", HTTP_AUTHORIZATION=f"Bearer {TOKEN}") for _ in range(2)]

        middleware(requests[0])
        with self.assertTokenQueries(0):
            middleware(requests[1])
            self.assertEqual(requests[1].access_token, self.access_token)
            self.assertEqual(requests[1].access_token.application, self.application)

    def test_token_without_user_or_application(self):
        self.create_token("bare", user=None, application=None)
        requests = [OauthlibRequest("https://example.com/") for _ in range(2)]

        self.assertTrue(OAuth2Validator().validate_bearer_token("bare", ["read"], requests[0]))
        with self.assertTokenQueries(0):
            self.assertTrue(OAuth2Validator().validate_bearer_token("bare", ["read"], requests[1]))
            self.assertIsNone(requests[1].user)
            self.assertIsNone(requests[1].client)

    def test_unknown_token_is_not_cached(self):
        self.assertEqual(self.call_api("later").status_code, 401)
        self.create_token("later")
        self.assert_cached("later")

    def test_secrets_are_not_in_the_cache(self):
        # Stored as it is, so that it would be found.
        Application.objects.filter(pk=self.application.pk).update(client_secret=CLEARTEXT_SECRET)
        with mock.patch.object(CacheBackend, "add") as add:
            self.assertEqual(self.call_api().status_code, 200)

        add.assert_called_once()
        written = repr(add.call_args)
        self.assertIn("Cached Application", written)
        self.assertNotIn(TOKEN, written)
        self.assertNotIn(CLEARTEXT_SECRET, written)
        self.assertNotIn(self.user.password, written)

    @isolate_apps("tests")
    def test_accessed_file_field_does_not_carry_its_instance_into_the_cache(self):
        from oauth2_provider.resource_server.token_cache import _dump

        class Profile(models.Model):
            password = models.CharField(max_length=10)
            avatar = models.FileField()

        profile = Profile(password="hash", avatar="me.png")
        self.assertEqual(profile.avatar.name, "me.png")  # reading it puts a FieldFile in __dict__

        _, values = _dump(profile, ("password",))
        self.assertEqual(values["avatar"], "me.png")
        self.assertIs(type(values["avatar"]), str)

    def test_omitted_columns_are_read_from_the_database(self):
        self.assert_cached()
        with self.assertTokenQueries(1):
            response = self.call_api(url="/token-value/")
        self.assertEqual(response.content.decode(), TOKEN)

    def test_cached_token_expires(self):
        self.assert_cached()
        with mock.patch("django.utils.timezone.now", return_value=self.access_token.expires):
            self.assertEqual(self.call_api().status_code, 401)

    def test_entry_does_not_outlive_the_token(self):
        self.create_token("short", expires=timezone.now() + timedelta(seconds=30))
        for token, longest in ((TOKEN, 60), ("short", 30)):
            with mock.patch.object(CacheBackend, "add") as add:
                self.assertEqual(self.call_api(token).status_code, 200)
            timeout = add.call_args.kwargs["timeout"]
            self.assertTrue(longest - 5 < timeout <= longest, timeout)

    def test_cached_token_is_scope_checked(self):
        self.assert_cached()
        self.assertEqual(self.call_api(url="/write/").status_code, 403)

    def test_cached_token_is_audience_checked(self):
        self.create_token("bound", resource=["https://api.example.com/v1"])
        validator = OAuth2Validator()

        def allowed(uri):
            return validator.validate_bearer_token("bound", ["read"], OauthlibRequest(uri))

        self.assertTrue(allowed("https://api.example.com/v1/users"))
        with self.assertTokenQueries(0):
            self.assertTrue(allowed("https://api.example.com/v1/users"))
            self.assertFalse(allowed("https://api.example.com/v2/users"))

    def test_cached_token_of_unusable_application_is_rejected(self):
        self.assert_cached()
        with mock.patch.object(Application, "is_usable", return_value=False), self.assertTokenQueries(0):
            self.assertEqual(self.call_api().status_code, 401)

    def test_revocation_endpoint(self):
        self.assert_cached()
        response = post_form(
            self.client,
            reverse("oauth2_provider:revoke-token"),
            {
                "client_id": self.application.client_id,
                "client_secret": CLEARTEXT_SECRET,
                "token": TOKEN,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.call_api().status_code, 401)

    def test_refresh_with_rotation(self):
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = True
        self._test_refresh()

    def test_refresh_without_rotation(self):
        """The new token is written to the same row, so only the checksum tells the old one."""
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = False
        self._test_refresh()
        self.assertEqual(AccessToken.objects.get().pk, self.access_token.pk)

    def test_refresh_without_rotation_and_hashed_storage(self):
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = False
        self.oauth2_settings.COMPLIANT_BCP_RFC9700_TOKEN_STORAGE = True
        self._test_refresh()

    def _test_refresh(self):
        RefreshToken.objects.create(
            user=self.user,
            application=self.application,
            token="the-refresh-token",
            access_token=self.access_token,
        )
        self.assert_cached()
        new_token = self.refresh()

        self.assertEqual(self.call_api().status_code, 401)
        self.assertEqual(self.call_api(new_token).status_code, 200)

    def test_revoked_token_family(self):
        family = "6e6d6a0c-2a3c-4b43-9a55-0d5b7d1f0c11"
        RefreshToken.objects.create(
            user=self.user,
            application=self.application,
            token="the-refresh-token",
            access_token=self.access_token,
            token_family=family,
        )
        self.assert_cached()
        RefreshToken.revoke_family(family)
        self.assertEqual(self.call_api().status_code, 401)

    def test_deleted_token(self):
        deletions = {
            "instance": lambda: AccessToken.objects.get(token=TOKEN).delete(),
            "queryset": lambda: AccessToken.objects.filter(token=TOKEN).delete(),
            "deferred": lambda: AccessToken.objects.filter(token=TOKEN).only("pk").delete(),
            "user": lambda: UserModel.objects.filter(pk=self.user.pk).delete(),
            "application": lambda: Application.objects.filter(pk=self.application.pk).delete(),
        }
        for name, delete in deletions.items():
            with self.subTest(name), transaction.atomic(using=TOKEN_DATABASE):
                self.assert_cached()
                delete()
                self.assertEqual(self.call_api().status_code, 401)
                # Undo the deletion for the next one.
                transaction.set_rollback(True, using=TOKEN_DATABASE)
            cache.clear()

    def test_changed_token(self):
        self.create_token("narrowed", scope="read write")
        self.assert_cached("narrowed")
        self.assertEqual(self.call_api("narrowed", url="/write/").status_code, 200)

        access_token = AccessToken.objects.get(token="narrowed")
        access_token.scope = "read"
        access_token.save(update_fields=["scope"])
        self.assertEqual(self.call_api("narrowed", url="/write/").status_code, 403)

    def test_request_that_read_the_token_before_its_revocation_does_not_cache_it(self):
        self.assert_cached()
        cache.clear()
        is_expired = AccessToken.is_expired

        def revoked_meanwhile(access_token):
            """Another request revokes the token once this one has read it."""
            AccessToken.objects.filter(pk=access_token.pk).delete()
            return is_expired(access_token)

        with mock.patch.object(AccessToken, "is_expired", revoked_meanwhile):
            self.assertEqual(self.call_api().status_code, 200)
        self.assertEqual(self.call_api().status_code, 401)

    def test_projects_sharing_a_cache_do_not_share_entries(self):
        """An authorization server and a resource server get the same tokens, but differ in users."""
        self.assert_cached()
        # From here on the database is that of a project that does not know the token.
        AccessToken.objects.update(token_checksum="0" * 64)
        self.assertEqual(self.call_api().status_code, 200)
        with override_settings(SECRET_KEY="the secret key of the other project"):
            self.assertEqual(self.call_api().status_code, 401)

    def test_cache_that_does_not_preserve_types_falls_back_to_the_database(self):
        with mock.patch.object(CacheBackend, "add") as add:
            self.assertEqual(self.call_api().status_code, 200)
        key, entry = add.call_args.args
        cache.set(key, json.loads(json.dumps(entry, cls=DjangoJSONEncoder)), 60)

        with self.assertLogs("oauth2_provider.resource_server.token_cache", level="ERROR"):
            self.assertEqual(self.call_api().status_code, 200)

    def test_cache_write_failure_does_not_fail_the_request(self):
        with (
            mock.patch.object(CacheBackend, "add", side_effect=ConnectionError("cache is down")),
            self.assertLogs("oauth2_provider.resource_server.token_cache", level="ERROR"),
        ):
            self.assertEqual(self.call_api().status_code, 200)

    def test_cache_failure_falls_back_to_the_database(self):
        self.assert_cached()
        failure = ConnectionError("cache is down")
        with (
            mock.patch.object(CacheBackend, "get", side_effect=failure),
            mock.patch.object(CacheBackend, "add", side_effect=failure) as add,
            mock.patch.object(CacheBackend, "set", side_effect=failure),
            self.assertLogs("oauth2_provider.resource_server.token_cache", level="ERROR"),
        ):
            self.assertEqual(self.call_api().status_code, 200)
            self.access_token.revoke()
            self.assertEqual(self.call_api().status_code, 401)
        # Waiting for the cache a second time would only slow the request down further.
        add.assert_not_called()

    @mock.patch("requests.post")
    def test_introspected_token(self, post):
        """A token of an external authorization server: neither introspected nor queried again."""
        self.oauth2_settings.RESOURCE_SERVER_INTROSPECTION_URL = "https://as.example.com/introspect/"
        self.oauth2_settings.RESOURCE_SERVER_AUTH_TOKEN = "rs-token"
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"active": True, "scope": "read", "username": "remote"}
        requests = [OauthlibRequest("https://example.com/") for _ in range(3)]

        for request in requests[:2]:
            self.assertTrue(OAuth2Validator().validate_bearer_token("external", ["read"], request))
        with self.assertTokenQueries(0):
            self.assertTrue(OAuth2Validator().validate_bearer_token("external", ["read"], requests[2]))
            self.assertEqual(requests[2].user.username, "remote")
        post.assert_called_once()


@override_settings(ROOT_URLCONF=__name__)
@pytest.mark.nologinrequiredmiddleware
@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(CACHE_SETTINGS)
class TestTokenLookupCacheTransactions(TokenCacheMixin, TransactionTestCase):
    def test_entry_written_during_the_revoking_transaction_is_dropped_on_commit(self):
        """Until the revocation commits, other connections still read, and may cache, the token."""
        with mock.patch.object(CacheBackend, "add") as add:
            self.assertEqual(self.call_api().status_code, 200)
        key, entry = add.call_args.args

        with transaction.atomic(using=TOKEN_DATABASE):
            self.access_token.revoke()
            cache.set(key, entry, 60)
            with self.assertTokenQueries(0):
                self.assertEqual(self.call_api().status_code, 200)

        self.assertEqual(self.call_api().status_code, 401)
