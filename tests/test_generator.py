import pytest
from django.core.exceptions import ImproperlyConfigured

from oauth2_provider.generators import BaseHashGenerator, generate_client_id, generate_client_secret

from .common_testing import OAuth2ProviderTestCase as TestCase


class MockHashGenerator(BaseHashGenerator):
    def hash(self):
        return 42


@pytest.mark.usefixtures("oauth2_settings")
class TestGenerators(TestCase):
    def test_generate_client_id(self):
        g = self.oauth2_settings.CLIENT_ID_GENERATOR_CLASS()
        self.assertEqual(len(g.hash()), 40)

        self.oauth2_settings.CLIENT_ID_GENERATOR_CLASS = MockHashGenerator
        self.assertEqual(generate_client_id(), 42)

    def test_generate_secret_id(self):
        g = self.oauth2_settings.CLIENT_SECRET_GENERATOR_CLASS()
        self.assertEqual(len(g.hash()), 128)

        self.oauth2_settings.CLIENT_SECRET_GENERATOR_CLASS = MockHashGenerator
        self.assertEqual(generate_client_secret(), 42)

    def test_generate_secret_rejects_unusable_length(self):
        # A length below 1 generated an empty client secret; a bool/float/str
        # length is the same misconfiguration and must name the setting.
        from oauth2_provider.generators import ClientSecretGenerator

        for length in (0, -1, True, 1.5, "128"):
            self.oauth2_settings.CLIENT_SECRET_GENERATOR_LENGTH = length
            with self.assertRaises(ImproperlyConfigured):
                ClientSecretGenerator().hash()

    def test_basegen_misuse(self):
        g = BaseHashGenerator()
        self.assertRaises(NotImplementedError, g.hash)
