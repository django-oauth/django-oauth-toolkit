import warnings
from copy import deepcopy
from datetime import timedelta

import pytest
from django.core import checks
from django.core.management import call_command
from django.core.management.base import SystemCheckError
from django.test import override_settings

from oauth2_provider.authorization_server.oidc.server import Server
from oauth2_provider.core.checks import (
    validate_access_token_expiry_configuration,
    validate_backchannel_logout,
    validate_refresh_token_configuration,
    validate_response_types_supported,
    validate_stored_authorization_request_model_setting,
    validate_swapped_model_consistency,
    validate_token_configuration,
    validate_userinfo_jwt_expiry_configuration,
    validate_userinfo_signing_server,
)

from . import presets
from .common_testing import OAuth2ProviderTestCase as TestCase
from .presets import OIDC_SETTINGS_BACKCHANNEL_LOGOUT


BAD_HANDLER_SETTINGS = deepcopy(OIDC_SETTINGS_BACKCHANNEL_LOGOUT)
BAD_HANDLER_SETTINGS["OIDC_BACKCHANNEL_LOGOUT_HANDLER"] = "sys.api_version"

UNIMPORTABLE_HANDLER_SETTINGS = deepcopy(OIDC_SETTINGS_BACKCHANNEL_LOGOUT)
UNIMPORTABLE_HANDLER_SETTINGS["OIDC_BACKCHANNEL_LOGOUT_HANDLER"] = "does.not.exist.handler"

MISSING_ISS_OIDC_ENDPOINT = deepcopy(OIDC_SETTINGS_BACKCHANNEL_LOGOUT)
MISSING_ISS_OIDC_ENDPOINT["OIDC_ISS_ENDPOINT"] = None

OIDC_DISABLED_SETTINGS = deepcopy(OIDC_SETTINGS_BACKCHANNEL_LOGOUT)
OIDC_DISABLED_SETTINGS["OIDC_ENABLED"] = False


@pytest.mark.oauth2_settings(OIDC_SETTINGS_BACKCHANNEL_LOGOUT)
@pytest.mark.parametrize(
    "name, value",
    [
        ("OIDC_BACKCHANNEL_LOGOUT_TOKEN_EXPIRE_SECONDS", 0),
        ("OIDC_BACKCHANNEL_LOGOUT_TOKEN_EXPIRE_SECONDS", -120),
        ("OIDC_BACKCHANNEL_LOGOUT_TOKEN_EXPIRE_SECONDS", timedelta(seconds=120)),
        ("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT", 0),
        ("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT", "5"),
        ("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT", float("inf")),
        ("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT", float("nan")),
        ("OIDC_BACKCHANNEL_LOGOUT_MAX_WORKERS", 0),
        ("OIDC_BACKCHANNEL_LOGOUT_MAX_WORKERS", 2.5),
        ("OIDC_BACKCHANNEL_LOGOUT_MAX_WORKERS", True),
    ],
)
def test_backchannel_logout_numeric_settings_must_be_positive(oauth2_settings, name, value):
    # Read only at dispatch time, where a bad value fails every delivery with no more than
    # a logged warning; a lifetime of zero or less mints tokens every relying party rejects.
    setattr(oauth2_settings, name, value)
    errors = validate_backchannel_logout(None)
    assert [e.id for e in errors] == ["oauth2_provider.E011"]
    assert name in errors[0].msg


@pytest.mark.oauth2_settings(OIDC_SETTINGS_BACKCHANNEL_LOGOUT)
def test_backchannel_logout_numeric_defaults_pass_the_check(oauth2_settings):
    oauth2_settings.OIDC_BACKCHANNEL_LOGOUT_TIMEOUT = 2.5
    assert validate_backchannel_logout(None) == []


class DjangoChecksTestCase(TestCase):
    def test_checks_pass(self):
        call_command("check")

    # CrossDatabaseRouter claims AccessToken is in beta while everything else is in alpha.
    # This will cause the database checks to fail.
    @override_settings(
        DATABASE_ROUTERS=["tests.db_router.CrossDatabaseRouter", "tests.db_router.AlphaRouter"]
    )
    def test_checks_fail_when_router_crosses_databases(self):
        message = (
            "The token models and the device grant model are expected to be stored in the same database."
        )
        with self.assertRaisesMessage(SystemCheckError, message):
            call_command("check")

    # DeviceGrantDatabaseRouter claims DeviceGrant is in beta while the tokens are in alpha.
    # The grant is consumed in the transaction that saves a device code grant's token, so
    # it has to live with the tokens (#1965).
    @override_settings(
        DATABASE_ROUTERS=["tests.db_router.DeviceGrantDatabaseRouter", "tests.db_router.AlphaRouter"]
    )
    def test_checks_fail_when_router_separates_device_grants_from_tokens(self):
        message = (
            "The token models and the device grant model are expected to be stored in the same database."
        )
        with self.assertRaisesMessage(SystemCheckError, message):
            call_command("check")

    def test_token_configuration_check_runs_without_a_database_alias(self):
        # Django 6.1 skips `database`-tagged checks unless an alias is passed explicitly
        # (`manage.py check --database default`). This check only asks the routers where the
        # token models would be written -- it never opens a connection -- so it must not carry
        # that tag, or a plain `manage.py check` would silently stop running it.
        self.assertNotIn(checks.Tags.database, validate_token_configuration.tags)
        self.assertIn(checks.Tags.models, validate_token_configuration.tags)

    def test_backchannel_logout_check_is_tagged(self):
        # An untagged check is skipped by tag-filtered runs (`manage.py check --tag
        # security`, which deploy pipelines commonly use), so this misconfiguration guard
        # has to carry the tag its neighbours do.
        self.assertIn(checks.Tags.security, validate_backchannel_logout.tags)

    @override_settings(OAUTH2_PROVIDER=OIDC_DISABLED_SETTINGS)
    def test_checks_fail_when_backchannel_is_enabled_and_oidc_is_disabled(self):
        message = "OIDC_ENABLED must be True to enable OIDC backchannel logout."
        with self.assertRaisesMessage(SystemCheckError, message):
            call_command("check")
        # The id the docs name, so that a project silencing it gets what it asked for.
        self.assertEqual([e.id for e in validate_backchannel_logout(None)], ["oauth2_provider.E009"])

    @override_settings(OAUTH2_PROVIDER=BAD_HANDLER_SETTINGS)
    def test_checks_fail_when_backchannel_logout_handler_is_not_callable(self):
        message = "OIDC_BACKCHANNEL_LOGOUT_HANDLER must be a callable."
        with self.assertRaisesMessage(SystemCheckError, message):
            call_command("check")
        self.assertEqual([e.id for e in validate_backchannel_logout(None)], ["oauth2_provider.E010"])

    @override_settings(OAUTH2_PROVIDER=UNIMPORTABLE_HANDLER_SETTINGS)
    def test_checks_report_an_unimportable_backchannel_logout_handler(self):
        # The setting is an import string, so a typo raises ImportError on access; the
        # check reports that instead of crashing `manage.py check`.
        errors = validate_backchannel_logout(None)
        self.assertEqual([e.id for e in errors], ["oauth2_provider.E010"])
        self.assertIn("does.not.exist.handler", errors[0].msg)

    @override_settings(OAUTH2_PROVIDER=MISSING_ISS_OIDC_ENDPOINT)
    def test_backchannel_logout_does_not_require_an_issuer_setting(self):
        # Logout tokens restate the issuer recorded on the ID Token, so no setting is needed.
        self.assertEqual(validate_backchannel_logout(None), [])


@pytest.mark.usefixtures("oauth2_settings")
class SwappedModelConsistencyCheckTestCase(TestCase):
    def _ids(self):
        return {m.id for m in validate_swapped_model_consistency(None)}

    def test_check_is_registered(self):
        # Guard against the @checks.register decorator being dropped: the direct-call
        # tests below would still pass, but Django would never run the check.
        from django.core.checks.registry import registry as checks_registry

        self.assertIn(
            validate_swapped_model_consistency,
            checks_registry.get_checks(include_deployment_checks=True),
        )

    def test_default_models_pass(self):
        # Both models default to the oauth2_provider app.
        self.assertNotIn("oauth2_provider.W011", self._ids())

    def test_token_pair_swapped_together_pass(self):
        self.oauth2_settings.ACCESS_TOKEN_MODEL = "myapp.AccessToken"
        self.oauth2_settings.REFRESH_TOKEN_MODEL = "myapp.RefreshToken"
        self.assertNotIn("oauth2_provider.W011", self._ids())

    def test_only_access_token_swapped_warns(self):
        # Regression for #634: swapping AccessToken but leaving RefreshToken on the
        # default app creates a cross-app circular FK that cannot be migrated.
        self.oauth2_settings.ACCESS_TOKEN_MODEL = "myapp.AccessToken"
        messages = validate_swapped_model_consistency(None)
        self.assertEqual([m.id for m in messages], ["oauth2_provider.W011"])
        self.assertIsInstance(messages[0], checks.Warning)

    def test_token_models_in_different_apps_warns(self):
        self.oauth2_settings.ACCESS_TOKEN_MODEL = "app_a.AccessToken"
        self.oauth2_settings.REFRESH_TOKEN_MODEL = "app_b.RefreshToken"
        self.assertIn("oauth2_provider.W011", self._ids())


@pytest.mark.usefixtures("oauth2_settings")
class RefreshTokenConfigurationCheckTestCase(TestCase):
    def _ids(self):
        return {m.id for m in validate_refresh_token_configuration(None)}

    def test_check_is_registered(self):
        from django.core.checks.registry import registry as checks_registry

        self.assertIn(
            validate_refresh_token_configuration,
            checks_registry.get_checks(include_deployment_checks=True),
        )

    def test_defaults_pass(self):
        # ROTATE_REFRESH_TOKEN defaults to True and reuse protection to False.
        self.assertNotIn("oauth2_provider.W012", self._ids())

    def test_reuse_protection_with_rotation_passes(self):
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = True
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = True
        self.assertNotIn("oauth2_provider.W012", self._ids())

    def test_rotation_off_without_reuse_protection_passes(self):
        # Non-rotating refresh tokens are legitimate for confidential clients
        # (RFC 6749 section 6); only the combination with reuse protection is incoherent.
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = False
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = False
        self.assertNotIn("oauth2_provider.W012", self._ids())

    def test_reuse_protection_without_rotation_warns(self):
        self.oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION = True
        self.oauth2_settings.ROTATE_REFRESH_TOKEN = False
        messages = validate_refresh_token_configuration(None)
        self.assertEqual([m.id for m in messages], ["oauth2_provider.W012"])
        self.assertIsInstance(messages[0], checks.Warning)


@pytest.mark.usefixtures("oauth2_settings")
class AccessTokenExpiryConfigurationCheckTestCase(TestCase):
    def _ids(self):
        return [m.id for m in validate_access_token_expiry_configuration(None)]

    def test_check_is_registered(self):
        from django.core.checks.registry import registry as checks_registry

        self.assertIn(
            validate_access_token_expiry_configuration,
            checks_registry.get_checks(include_deployment_checks=True),
        )

    @override_settings(OAUTH2_PROVIDER={"ACCESS_TOKEN_EXPIRE_SECONDS": "nope.not_importable"})
    def test_unimportable_string_is_reported_not_raised(self):
        messages = validate_access_token_expiry_configuration(None)
        self.assertEqual([m.id for m in messages], ["oauth2_provider.E006"])

    def test_check_is_tagged(self):
        # An untagged check is skipped by tag-filtered runs (`manage.py check --tag ...`),
        # so it must carry a tag like every other check in the module.
        self.assertIn(checks.Tags.security, validate_access_token_expiry_configuration.tags)

    def test_valid_values_pass(self):
        for value in (36000, timedelta(minutes=5), lambda request: 60):
            with self.subTest(value=value):
                self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS = value
                self.assertEqual(self._ids(), [])

    def test_invalid_static_value_errors(self):
        # A string is treated as a dotted path to the callable, so an unimportable one is
        # a misconfiguration too -- and must be reported, not raised out of the check.
        for value in (0, -1, "not a number"):
            with self.subTest(value=value):
                self.oauth2_settings.ACCESS_TOKEN_EXPIRE_SECONDS = value
                messages = validate_access_token_expiry_configuration(None)
                self.assertEqual([m.id for m in messages], ["oauth2_provider.E006"])
                self.assertIsInstance(messages[0], checks.Error)


class UnconstructibleServer:
    """An OAUTH2_SERVER_CLASS that cannot be built at check time."""

    def __init__(self, *args, **kwargs):
        raise RuntimeError("not constructible at check time")


class RegistrylessServer:
    """An OAUTH2_SERVER_CLASS that builds but exposes no response type registry."""

    def __init__(self, *args, **kwargs):
        pass


@pytest.mark.usefixtures("oauth2_settings")
class ResponseTypesSupportedCheckTestCase(TestCase):
    def _messages(self):
        return [m for m in validate_response_types_supported(None) if m.id == "oauth2_provider.W013"]

    def test_check_is_registered_as_a_deploy_check(self):
        from django.core.checks.registry import registry as checks_registry

        self.assertIn(
            validate_response_types_supported,
            checks_registry.get_checks(include_deployment_checks=True),
        )
        # Advertising an unreachable response type is a misconfiguration rather than a
        # runtime fault, so it is only reported by `manage.py check --deploy`.
        self.assertNotIn(validate_response_types_supported, checks_registry.get_checks())

    def test_default_response_types_pass(self):
        self.assertEqual(self._messages(), [])

    def test_unregistered_response_type_warns_with_the_accepted_values(self):
        self.oauth2_settings.OAUTH2_RESPONSE_TYPES_SUPPORTED = ["code", "code assertion"]
        (message,) = self._messages()
        self.assertIsInstance(message, checks.Warning)
        self.assertIn("code assertion", message.msg)
        self.assertIn("OAUTH2_RESPONSE_TYPES_SUPPORTED", message.msg)
        self.assertIn("The configured server accepts:", message.hint)

    def test_oidc_response_types_are_not_checked_while_oidc_is_disabled(self):
        # The OIDC discovery document that advertises them is not served, and the
        # non-OIDC server registers none of the id_token response types.
        self.oauth2_settings.OIDC_RESPONSE_TYPES_SUPPORTED = ["id_token token", "token id_token"]
        self.assertEqual(self._messages(), [])

    def test_a_non_string_entry_is_reported_rather_than_raised(self):
        # `manage.py check` does not catch exceptions raised by a check, so a malformed
        # entry must not be allowed to abort the whole command.
        self.oauth2_settings.OAUTH2_RESPONSE_TYPES_SUPPORTED = ["code", 123]
        (message,) = self._messages()
        self.assertIsInstance(message, checks.Warning)
        self.assertIn("123", message.msg)
        self.assertIn("The configured server accepts:", message.hint)

    def test_an_unusable_server_class_disables_the_check_rather_than_failing_it(self):
        # A custom OAUTH2_SERVER_CLASS is not guaranteed to be constructible at check
        # time, nor to expose a registry. There is then nothing to compare the advertised
        # values against, and `manage.py check` must still complete.
        self.oauth2_settings.OAUTH2_RESPONSE_TYPES_SUPPORTED = ["code", "code assertion"]
        for server_class in (
            "tests.test_django_checks.UnconstructibleServer",
            "tests.test_django_checks.RegistrylessServer",
        ):
            with self.subTest(server_class=server_class):
                self.oauth2_settings.OAUTH2_SERVER_CLASS = server_class
                self.assertEqual(self._messages(), [])

    def test_the_check_survives_a_deprecated_backend_under_warnings_as_errors(self):
        # The check must not depend on OAUTH2_BACKEND_CLASS being constructible: the
        # deprecated JSONOAuthLibCore raises its DeprecationWarning as an exception under
        # warnings-as-errors, which would otherwise silently return no messages.
        self.oauth2_settings.OAUTH2_BACKEND_CLASS = "oauth2_provider.core.backends_oauthlib.JSONOAuthLibCore"
        self.oauth2_settings.OAUTH2_RESPONSE_TYPES_SUPPORTED = ["code", "code assertion"]
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            (message,) = self._messages()
        self.assertIn("code assertion", message.msg)


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class OIDCResponseTypesSupportedCheckTestCase(TestCase):
    def _messages(self):
        return [m for m in validate_response_types_supported(None) if m.id == "oauth2_provider.W013"]

    def test_default_oidc_response_types_pass(self):
        # Every default entry is a canonical ordering registered by oauthlib's OIDC server.
        self.assertEqual(self._messages(), [])

    def test_permuted_oidc_response_types_pass(self):
        # The order of a multi-valued response_type does not matter (RFC 6749 §3.1.1),
        # and the authorization endpoint maps each permutation to the registered one.
        self.oauth2_settings.OIDC_RESPONSE_TYPES_SUPPORTED = [
            "code",
            "token id_token",
            "id_token code",
            "token code",
            "token id_token code",
        ]
        self.assertEqual(self._messages(), [])

    def test_repeated_value_warns(self):
        # A response type naming a value twice is not a valid response-type (RFC 6749
        # Appendix A.3) and is not served, whatever registered value it resembles.
        self.oauth2_settings.OIDC_RESPONSE_TYPES_SUPPORTED = ["code", "id_token token token"]
        (message,) = self._messages()
        self.assertIsInstance(message, checks.Warning)
        self.assertIn("id_token token token", message.msg)
        self.assertIn("OIDC_RESPONSE_TYPES_SUPPORTED", message.msg)
        self.assertIn("The configured server accepts:", message.hint)

    def test_implicit_entries_dropped_by_the_bcp_gate_are_not_reported(self):
        # With COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT enabled, bcp_filter_response_types()
        # removes implicit entries from both discovery documents, so a permuted implicit
        # entry is never advertised and warning about it would be wrong.
        self.oauth2_settings.COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT = True
        self.oauth2_settings.OIDC_RESPONSE_TYPES_SUPPORTED = ["code", "token id_token"]
        self.assertEqual(self._messages(), [])

    def test_hybrid_entries_are_still_reported_under_the_bcp_gate(self):
        # A response type containing `code` is not implicit, so the gate does not drop it
        # and an unregistered one is still advertised and still unreachable.
        self.oauth2_settings.COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT = True
        self.oauth2_settings.OIDC_RESPONSE_TYPES_SUPPORTED = ["code", "code token token"]
        (message,) = self._messages()
        self.assertIn("code token token", message.msg)
        self.assertIn("The configured server accepts:", message.hint)


class DerivedOIDCServer(Server):
    """A custom OIDC_SERVER_CLASS that keeps signed UserInfo responses."""


@pytest.mark.usefixtures("oauth2_settings")
@pytest.mark.oauth2_settings(presets.OIDC_SETTINGS_RW)
class UserInfoSigningServerCheckTestCase(TestCase):
    def _messages(self, **overrides):
        if overrides:
            self.oauth2_settings.update({**presets.OIDC_SETTINGS_RW, **overrides})
        return [m for m in validate_userinfo_signing_server(None) if m.id == "oauth2_provider.I001"]

    def test_default_server_class_passes(self):
        self.assertEqual(self._messages(), [])

    def test_a_derived_server_class_passes(self):
        self.assertEqual(self._messages(OIDC_SERVER_CLASS="tests.test_django_checks.DerivedOIDCServer"), [])

    def test_a_plain_oauthlib_server_class_is_reported(self):
        for setting in ("OIDC_SERVER_CLASS", "OAUTH2_SERVER_CLASS"):
            with self.subTest(setting=setting):
                (message,) = self._messages(**{setting: "oauthlib.openid.Server"})
                # Informational: signing is opt-in, so it must not fail --fail-level WARNING.
                self.assertIsInstance(message, checks.Info)
                self.assertIn("userinfo_signed_response_alg", message.msg)
                self.assertIn("oauth2_provider.authorization_server.oidc.server.Server", message.hint)

    def test_a_validator_without_the_hook_is_reported(self):
        (message,) = self._messages(OAUTH2_VALIDATOR_CLASS="oauthlib.openid.RequestValidator")
        self.assertIn("OAUTH2_VALIDATOR_CLASS", message.hint)

    def test_nothing_is_advertised_without_an_rsa_key(self):
        # Discovery does not advertise userinfo signing, and clean() refuses RS256.
        self.assertEqual(
            self._messages(OIDC_RSA_PRIVATE_KEY="", OIDC_SERVER_CLASS="oauthlib.openid.Server"), []
        )

    def test_an_unimportable_server_class_does_not_fail_the_check(self):
        self.assertEqual(self._messages(OIDC_SERVER_CLASS="tests.does_not_exist.Server"), [])


@pytest.mark.usefixtures("oauth2_settings")
class UserInfoJWTExpiryCheckTestCase(TestCase):
    def _messages(self):
        return [m for m in validate_userinfo_jwt_expiry_configuration(None) if m.id == "oauth2_provider.E007"]

    def test_valid_values_pass(self):
        for value in (None, 300, 300.5, timedelta(minutes=5)):
            with self.subTest(value=repr(value)):
                self.oauth2_settings.OIDC_USERINFO_JWT_EXPIRE_SECONDS = value
                self.assertEqual(self._messages(), [])

    def test_invalid_values_are_errors(self):
        for value in (0, -1, "300", True):
            with self.subTest(value=repr(value)):
                self.oauth2_settings.OIDC_USERINFO_JWT_EXPIRE_SECONDS = value
                (message,) = self._messages()
                self.assertIsInstance(message, checks.Error)
                self.assertIn("OIDC_USERINFO_JWT_EXPIRE_SECONDS", message.msg)


class StoredAuthorizationRequestModelSettingCheckTestCase(TestCase):
    def test_check_is_registered(self):
        from django.core.checks.registry import registry as checks_registry

        self.assertIn(validate_stored_authorization_request_model_setting, checks_registry.get_checks())

    def test_passes_without_the_old_setting(self):
        self.assertEqual(validate_stored_authorization_request_model_setting(None), [])

    def test_old_setting_is_an_error(self):
        for value in ("myapp.PushedAuthorizationRequest", "oauth2_provider.PushedAuthorizationRequest"):
            with self.subTest(value=value), override_settings(OAUTH2_PROVIDER_PAR_REQUEST_MODEL=value):
                (message,) = validate_stored_authorization_request_model_setting(None)
                self.assertIsInstance(message, checks.Error)
                self.assertEqual(message.id, "oauth2_provider.E008")
                self.assertIn("OAUTH2_PROVIDER_STORED_AUTHORIZATION_REQUEST_MODEL", message.msg)

    @override_settings(
        OAUTH2_PROVIDER_PAR_REQUEST_MODEL="myapp.PushedAuthorizationRequest",
        OAUTH2_PROVIDER_STORED_AUTHORIZATION_REQUEST_MODEL="myapp.StoredAuthorizationRequest",
    )
    def test_passes_once_the_new_setting_is_set(self):
        # The swap is honored under the new name, so migration 0029 is safe.
        self.assertEqual(validate_stored_authorization_request_model_setting(None), [])

    @override_settings(OAUTH2_PROVIDER_PAR_REQUEST_MODEL="myapp.PushedAuthorizationRequest")
    def test_old_setting_stops_migrate(self):
        # call_command skips system checks by default; manage.py migrate does not.
        with self.assertRaisesMessage(SystemCheckError, "oauth2_provider.E008"):
            call_command("migrate", "--check", verbosity=0, skip_checks=False)
