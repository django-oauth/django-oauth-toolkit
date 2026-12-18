from urllib.parse import urlencode

from django.contrib.auth import get_user_model
from django.test import override_settings
from django.urls import resolve, reverse

from oauth2_provider.models import get_application_model

from .common_testing import OAuth2ProviderTestCase as TestCase


Application = get_application_model()
UserModel = get_user_model()

FORM = "application/x-www-form-urlencoded"


@override_settings(APPEND_SLASH=True)
class TestEndpointsWithoutTrailingSlash(TestCase):
    @classmethod
    def setUpTestData(cls):
        user = UserModel.objects.create_user("slash_user", "slash@example.com", "123456")
        cls.application = Application.objects.create(
            name="Slash Application",
            user=user,
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_CLIENT_CREDENTIALS,
            client_secret="s3cr3t",
        )

    def post(self, path):
        body = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": self.application.client_id,
                "client_secret": "s3cr3t",
            }
        )
        return self.client.post(path, data=body, content_type=FORM)

    def test_token_without_slash_is_not_redirected(self):
        response = self.post("/o/token")
        self.assertEqual(response.status_code, 200)
        self.assertIn("access_token", response.json())

    def test_endpoints_without_slash_are_not_redirected(self):
        for path in ("/o/revoke_token", "/o/introspect", "/o/par", "/o/device-authorization"):
            with self.subTest(path=path):
                self.assertNotIn(self.post(path).status_code, (301, 302, 404, 405))
                self.assertIs(resolve(path).func.view_class, resolve(path + "/").func.view_class)

    def test_endpoints_with_slash_still_work(self):
        self.assertEqual(self.post("/o/token/").status_code, 200)

    def test_reverse_keeps_trailing_slash(self):
        self.assertEqual(reverse("oauth2_provider:token"), "/o/token/")
        self.assertEqual(reverse("oauth2_provider:revoke-token"), "/o/revoke_token/")
