from django.apps import AppConfig


class DOTConfig(AppConfig):
    name = "oauth2_provider"
    verbose_name = "Django OAuth Toolkit"

    def ready(self):
        # Connect the receiver that records when each session was authenticated.
        from .authorization_server import sessions  # noqa: F401

        # Import checks to ensure they run.
        from .core import checks  # noqa: F401

        # Connect the receivers that drop changed access tokens from the cache.
        from .resource_server import token_cache  # noqa: F401
