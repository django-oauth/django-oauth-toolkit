from array import array
from collections import UserString, deque

import pytest
from django.urls import reverse
from django.utils.functional import lazy, lazystr

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .rsa_keys import (
    UNUSABLE_INACTIVE_RSA_KEYS,
    UNUSABLE_RSA_PRIVATE_KEYS,
    USABLE_RSA_PRIVATE_KEYS,
    ReiterableKeys,
    rsa_public_pem,
)


ACTIVE_KID = "s4a1o8mFEd1tATAIH96caMlu4hOxzBUaI2QTqbYNBHs"
INACTIVE_KID = "AJ_IkYJUFWqiKKE2FvPIESroTvownbaj0OzL939oIIE"


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class TestJwksInfoViewKeys(TestCase):
    """
    What the JWKS document publishes for each shape `OIDC_RSA_PRIVATE_KEY` and
    `OIDC_RSA_PRIVATE_KEYS_INACTIVE` can be given.
    """

    def get(self):
        response = self.client.get(reverse("oauth2_provider:jwks-info"))
        self.assertEqual(response.status_code, 200)
        return response

    def get_keys(self):
        return self.get().json()["keys"]

    def assertCachedFor(self, response, seconds):
        self.assertEqual(
            response["Cache-Control"],
            f"public, max-age={seconds}, stale-while-revalidate={seconds}, stale-if-error={seconds}",
        )

    def assertNotCached(self, response):
        self.assertEqual(response["Cache-Control"], "no-store")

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
        for name, build in UNUSABLE_INACTIVE_RSA_KEYS.items():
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
        for name in ("encrypted", "ec", "ed25519", "dsa", "sm2"):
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

    def test_inactive_keys_in_any_collection(self):
        usable = self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE[0]
        for value in (
            (usable,),
            {usable},
            frozenset([usable]),
            deque([usable]),
            {"retired": usable}.values(),
            ReiterableKeys([usable]),
        ):
            with self.subTest(type(value).__name__):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = value
                with self.assertNoLogs("oauth2_provider", level="ERROR"):
                    keys = self.get_keys()
                self.assertEqual([key["kid"] for key in keys], [ACTIVE_KID, INACTIVE_KID])

    def test_lazy_collection_of_inactive_keys(self):
        # Only a lazy string is a single key; a lazy list or tuple is read like a plain one.
        pem = self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE[0]
        for collection in (list, tuple):
            for keys, expected in (([pem], [ACTIVE_KID, INACTIVE_KID]), ([], [ACTIVE_KID])):
                with self.subTest(collection=collection.__name__, keys=len(keys)):
                    value = lazy(lambda: collection(keys), collection)()
                    self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = value
                    for _request in range(2):
                        self.assertEqual([key["kid"] for key in self.get().json()["keys"]], expected)

    def test_no_inactive_keys(self):
        # None, and a value that holds no key (empty or only whitespace, in any of the types
        # that hold text or bytes), mean no inactive keys. On master each empty one already
        # gave no keys; a blank one answered HTTP 500.
        for value in (
            None,
            "",
            b"",
            bytearray(),
            memoryview(b""),
            array("B"),
            lazystr(""),
            UserString(""),
            " ",
            b" \n",
            bytearray(b"\t"),
            memoryview(b" "),
            array("B", b" "),
            lazystr("  "),
            UserString(" \n"),
        ):
            with self.subTest(value=value):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = value
                with self.assertNoLogs("oauth2_provider", level="ERROR"):
                    response = self.get()
                self.assertEqual([key["kid"] for key in response.json()["keys"]], [ACTIVE_KID])
                self.assertCachedFor(response, self.oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS)

    def test_inactive_keys_that_are_not_a_collection(self):
        # A single PEM string, in the types that hold text or bytes, would otherwise be read
        # one character at a time, logging an error for each of them on every request. An
        # iterator would be empty from the second request on, with nothing logged.
        pem = self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE[0]
        for value, type_name in (
            (pem, "str"),
            (pem.encode(), "bytes"),
            (bytearray(pem.encode()), "bytearray"),
            (memoryview(pem.encode()), "memoryview"),
            (array("B", pem.encode()), "array"),
            (lazystr(pem), "lazy string"),
            (UserString(pem), "UserString"),
            (12345, "int"),
            ((key for key in [pem]), "generator"),
            (iter([pem]), "list_iterator"),
            (map(str.strip, [pem]), "map"),
        ):
            with self.subTest(type_name):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = value
                for _request in range(2):
                    with self.assertLogs("oauth2_provider", level="ERROR") as logs:
                        response = self.get()
                    self.assertEqual(len(logs.output), 1)
                    self.assertTrue(logs.output[0].endswith(f"it must be a list of keys, not {type_name}"))
                    self.assertNotIn(pem.splitlines()[1], logs.output[0])
                    self.assertEqual([key["kid"] for key in response.json()["keys"]], [ACTIVE_KID])
                    self.assertNotCached(response)

    def test_a_complete_document_is_cached(self):
        response = self.get()
        self.assertEqual(len(response.json()["keys"]), 2)
        self.assertCachedFor(response, self.oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS)

    def test_a_document_missing_a_configured_key_is_not_cached(self):
        # A relying party that cached it would stop verifying ID Tokens signed with the missing
        # key until the document expires, even after the setting is fixed.
        usable = self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE[0]
        for active, inactive in (
            ("not a pem", [usable]),  # the active key is missing
            (usable, ["not a pem"]),  # an inactive key is missing
            ("not a pem", []),  # the document is empty
        ):
            with self.subTest(active=active[:9], inactive=[pem[:9] for pem in inactive]):
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEY = active
                self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = inactive
                with self.assertLogs("oauth2_provider", level="ERROR"):
                    self.assertNotCached(self.get())

    def test_inactive_key_kept_as_its_public_half(self):
        # Published as before, with the same kid as the private key it came from.
        inactive = self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE[0]
        self.oauth2_settings.OIDC_RSA_PRIVATE_KEYS_INACTIVE = [rsa_public_pem(inactive)]
        with self.assertNoLogs("oauth2_provider", level="ERROR"):
            response = self.get()
        self.assertEqual([key["kid"] for key in response.json()["keys"]], [ACTIVE_KID, INACTIVE_KID])
        self.assertCachedFor(response, self.oauth2_settings.OIDC_JWKS_MAX_AGE_SECONDS)

    def test_active_key_kept_as_its_public_half(self):
        # The server cannot sign with it, so it is left out like any unusable key.
        self.oauth2_settings.OIDC_RSA_PRIVATE_KEY = rsa_public_pem()
        with self.assertLogs("oauth2_provider", level="ERROR"):
            response = self.get()
        self.assertEqual([key["kid"] for key in response.json()["keys"]], [INACTIVE_KID])
        self.assertNotCached(response)
