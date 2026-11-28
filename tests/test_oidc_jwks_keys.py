import pytest
from django.urls import reverse

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .rsa_keys import UNUSABLE_RSA_PRIVATE_KEYS, USABLE_RSA_PRIVATE_KEYS


ACTIVE_KID = "s4a1o8mFEd1tATAIH96caMlu4hOxzBUaI2QTqbYNBHs"
INACTIVE_KID = "AJ_IkYJUFWqiKKE2FvPIESroTvownbaj0OzL939oIIE"


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class TestJwksInfoViewKeys(TestCase):
    """
    What the JWKS document publishes for each shape `OIDC_RSA_PRIVATE_KEY` and
    `OIDC_RSA_PRIVATE_KEYS_INACTIVE` can be given.
    """

    def get_keys(self):
        response = self.client.get(reverse("oauth2_provider:jwks-info"))
        self.assertEqual(response.status_code, 200)
        return response.json()["keys"]

    def test_usable_rsa_key_however_it_is_wrapped(self):
        self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = []
        for name, pem in USABLE_RSA_PRIVATE_KEYS.items():
            with self.subTest(name):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEY = pem
                with self.assertNoLogs("oauth2_provider", level="ERROR"):
                    keys = self.get_keys()
                self.assertEqual([key["kid"] for key in keys], [ACTIVE_KID])

    def test_unusable_rsa_key(self):
        # A key that cannot be used is left out and logged, instead of the document failing
        # (HTTP 500) for every client that fetches it.
        self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = []
        for name, build in UNUSABLE_RSA_PRIVATE_KEYS.items():
            with self.subTest(name):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEY = build()
                with self.assertLogs("oauth2_provider", level="ERROR") as logs:
                    keys = self.get_keys()
                self.assertEqual(keys, [])
                self.assertEqual(len(logs.output), 1)

    def test_unusable_rsa_key_among_usable_ones(self):
        usable = self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE[0]
        for name, build in UNUSABLE_RSA_PRIVATE_KEYS.items():
            with self.subTest(name):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = [build(), usable]
                with self.assertLogs("oauth2_provider", level="ERROR") as logs:
                    keys = self.get_keys()
                self.assertEqual(
                    [(key["kty"], key["alg"], key["kid"]) for key in keys],
                    [("RSA", "RS256", ACTIVE_KID), ("RSA", "RS256", INACTIVE_KID)],
                )
                self.assertEqual(len(logs.output), 1)

    def test_the_key_is_not_in_the_log(self):
        # An encrypted key or a key of another type is still a secret.
        self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = []
        for name in ("encrypted", "ec", "ed25519", "dsa"):
            with self.subTest(name):
                pem = UNUSABLE_RSA_PRIVATE_KEYS[name]()
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEY = pem
                with self.assertLogs("oauth2_provider", level="ERROR") as logs:
                    self.get_keys()
                for line in pem.splitlines()[1:-1]:
                    self.assertNotIn(line, logs.output[0])

    def test_only_public_members_are_published(self):
        for key in self.get_keys():
            self.assertEqual(sorted(key), ["alg", "e", "kid", "kty", "n", "use"])
