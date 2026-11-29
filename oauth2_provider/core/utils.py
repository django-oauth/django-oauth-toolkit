import functools
import secrets
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from cryptography.exceptions import UnsupportedAlgorithm
from django.conf import settings
from jwcrypto import jwk
from jwcrypto.common import JWException
from oauthlib.common import Request
from oauthlib.oauth2.rfc6749.errors import InvalidGrantError, OAuth2Error
from oauthlib.oauth2.rfc8628 import errors as rfc8628_errors


if TYPE_CHECKING:
    from oauth2_provider.models import AbstractDeviceGrant


def parse_bearer_token(auth_header):
    """
    Extract the token from a Bearer ``Authorization`` header value.

    Implements RFC 7235 / RFC 6750 semantics: the scheme match is
    case-insensitive ("bearer", "Bearer" and "BEARER" are all accepted) and
    exact (schemes that merely start with "Bearer", e.g. "BearerX", are
    rejected), and any whitespace runs around the scheme and token are
    tolerated. RFC 6750 Bearer credentials are a single ``token68`` value and
    cannot contain whitespace, so values with more than one whitespace-separated
    part after the scheme (e.g. "Bearer token extra") are rejected.

    Return the token string, or ``None`` if the header is not a well-formed
    Bearer authorization.
    """
    if not auth_header:
        return None
    # maxsplit=2 (not 1) so whitespace inside the credentials produces a third
    # element and fails the length check — a token68 value cannot contain
    # whitespace — while still bounding the work on long malformed headers.
    splits = auth_header.split(maxsplit=2)
    if len(splits) != 2 or splits[0].lower() != "bearer":
        return None
    return splits[1]


@functools.lru_cache()
def jwk_from_pem(pem_string):
    """
    A cached version of jwcrypto.JWK.from_pem.
    Converting from PEM is expensive for large keys such as those using RSA.
    """
    return jwk.JWK.from_pem(pem_string.encode("utf-8"))


def rsa_private_jwk_from_pem(pem_string: str) -> jwk.JWK:
    """
    The RSA private key in *pem_string*, as `OIDC_RSA_PRIVATE_KEY` and the entries of
    `OIDC_RSA_PRIVATE_KEYS_INACTIVE` have to be.

    Raises :class:`ValueError` naming the reason when it is anything else: not a string,
    not a PEM private key, an encrypted key, a key of another type (`jwk_from_pem` accepts
    EC and OKP keys too), or a public key. The message never includes the key.
    """
    try:
        key = jwk_from_pem(pem_string)
    except (JWException, UnsupportedAlgorithm, ValueError, TypeError, AttributeError) as exc:
        # ValueError: not a PEM private key. TypeError: the key is encrypted, or the value
        # is not hashable. AttributeError: the value is not a string. JWException: a key
        # type jwcrypto does not handle, such as DSA. UnsupportedAlgorithm: a key type the
        # `cryptography` package does not handle, such as SM2.
        raise ValueError(f"it could not be loaded ({type(exc).__name__}: {exc})") from exc
    if key.get("kty") != "RSA":
        raise ValueError(f"its key type is {key.get('kty')}, not RSA")
    if not key.has_private:
        raise ValueError("it is a public key")
    return key


def inactive_rsa_private_keys(value) -> list:
    """
    The entries of `OIDC_RSA_PRIVATE_KEYS_INACTIVE`, from any collection of keys. ``None``
    means there are none.

    Raises :class:`ValueError` when *value* is not a collection, such as a single key given
    as a string, which would otherwise be read one character at a time.
    """
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        raise ValueError(f"not a {type(value).__name__}")
    try:
        return list(value)
    except TypeError:
        raise ValueError(f"not a {type(value).__name__}") from None


def jwk_allows_verification(key):
    """True when the JWK's own restrictions permit signature verification.

    RFC 7517: ``use`` and ``key_ops`` each constrain what a key may do; honor
    whichever is present (a key declaring only e.g. encryption operations must
    never be tried for JWS verification).
    """
    if key.get("use", "sig") != "sig":
        return False
    key_ops = key.get("key_ops")
    if key_ops is not None and "verify" not in key_ops:
        return False
    return True


def get_timezone(time_zone):
    """
    Return the given time zone name as a tzinfo instance.
    """
    try:
        import zoneinfo
    except ImportError:
        import pytz

        return pytz.timezone(time_zone)
    else:
        if getattr(settings, "USE_DEPRECATED_PYTZ", False):
            import pytz

            return pytz.timezone(time_zone)
        return zoneinfo.ZoneInfo(time_zone)


def user_code_generator(user_code_length: int = 8) -> str:
    """
    Recommended user code that retains enough entropy but doesn't
    ruin the user experience of typing the code in.

    This follows the guidance in:
    https://datatracker.ietf.org/doc/html/rfc8628#section-5.1
    with an explanation of the entropy this implementation provides.

    entropy (in bits) = length of user code * log2(size of the character set)

    This implementation uses a 32-character (RFC 4648 Base32hex, ``0-9A-V``)
    alphabet, so for the default length of 8 characters:

        e = 8 * log2(32) = 8 * 5 = 40 bits

    i.e. there are 32^8 == 2^40 possible codes. (The generated code is a plain
    string with no separator; any grouping/hyphenation is a presentation concern
    for the UI, not part of the value.)

    An attacker would need to try up to 2^40 combinations to exhaust the space.
    The device grant does expire (its validity window is enforced), but this
    library does not itself rate-limit the verification step, so deployments
    should keep the code's validity window short and rate-limit the verification
    endpoint to make brute-forcing impractical.

    The code is drawn from ``secrets`` (a CSPRNG) rather than ``random`` so
    that the ``user_code`` is unguessable, as required for device-flow
    credentials by RFC 8628 sections 5.1 and 5.2.
    """
    if user_code_length < 1:
        raise ValueError("user_code_length needs to be greater than 0")

    # base32 character space
    character_space = "0123456789ABCDEFGHIJKLMNOPQRSTUV"

    # being explicit with length
    user_code = [""] * user_code_length

    for i in range(user_code_length):
        user_code[i] = secrets.choice(character_space)

    return "".join(user_code)


def add_iss_to_redirect(uri: str, issuer: str) -> str:
    """
    Append the RFC 9207 ``iss`` parameter to an authorization-response redirect URI.

    The parameter is added to the fragment for implicit responses (which carry their
    parameters in the fragment) and to the query component otherwise.
    """
    parts = list(urlparse(uri))
    # RFC 9207 requires a single, unambiguous issuer, so drop any pre-existing `iss`
    # from BOTH the query and the fragment (e.g. one carried in the registered redirect
    # URI) before adding the server's value to whichever component carries the response.
    query = [(k, v) for k, v in parse_qsl(parts[4], keep_blank_values=True) if k != "iss"]
    fragment = [(k, v) for k, v in parse_qsl(parts[5], keep_blank_values=True) if k != "iss"]
    if parts[5]:  # fragment present -> implicit/hybrid front-channel response
        fragment.append(("iss", issuer))
    else:
        query.append(("iss", issuer))
    parts[4] = urlencode(query)
    parts[5] = urlencode(fragment)
    return urlunparse(parts)


def device_grant_error(device: "AbstractDeviceGrant") -> type[OAuth2Error] | None:
    """
    The RFC 8628 section 3.5 error a token request for ``device`` is answered with:
    ``AccessDenied`` for a denied grant, ``InvalidGrantError`` (RFC 6749 section 5.2) for one
    whose ``device_code`` was already redeemed for a token, ``ExpiredTokenError`` for one past
    its deadline (``is_expired()`` marks it expired), ``AuthorizationPendingError`` for one the
    user has not decided on yet. ``None`` for an authorized grant, and for any other status,
    which callers treat as invalid.

    A used grant is answered the same way whether or not its deadline has passed, so a spent
    code never reads as merely expired: ``is_expired()`` never expires a used grant, and the
    used check comes after it because ``is_expired()`` re-reads the status when a redemption
    landed between the grant's load and the expiry check, so that poll gets ``invalid_grant``
    too rather than falling through as an unknown status.

    Shared by ``TokenView.device_flow_token_response`` and
    ``OAuth2Validator.validate_device_code`` so both answer a poll the same way.
    """
    if device.status == device.DENIED:
        return rfc8628_errors.AccessDenied
    if device.is_expired():
        return rfc8628_errors.ExpiredTokenError
    if device.status == device.USED:
        return InvalidGrantError
    if device.status == device.AUTHORIZATION_PENDING:
        return rfc8628_errors.AuthorizationPendingError
    return None


def set_oauthlib_user_to_device_request_user(request: Request) -> None:
    """
    The user isn't known when the device flow is initiated by a device.
    All we know is the client_id.

    However, when the user logins in order to submit the user code
    from the device we now know which user is trying to authenticate
    their device. We update the device user field at this point
    and save it in the db.

    This function is added to the pre_token stage during the device code grant's
    create_token_response where we have the oauthlib Request object which is what's used
    to populate the user field in the device model
    """
    # Since this function is used in the settings module, it will lead to circular imports
    # since django isn't fully initialised yet when settings run
    from oauth2_provider.models import AbstractDeviceGrant, get_device_grant_model

    device_grant_model = get_device_grant_model()
    try:
        device: AbstractDeviceGrant = device_grant_model.objects.get(
            device_code=request._params["device_code"]
        )
    except device_grant_model.DoesNotExist:
        # oauthlib 4.0.1 and later answer an unknown device_code with invalid_grant from
        # OAuth2Validator.validate_device_code, which runs after the pre-token validators.
        # Older oauthlib never gets here: TokenView refuses the unknown code first.
        return
    request.user = device.user
    # The grant's scopes replace a ``scope`` parameter sent with the poll, and
    # OAuth2Validator.get_default_scopes() returns them while the grant is on the request,
    # so oauthlib's fallback for an empty scope set does not add the current default scopes.
    request.scope = device.scope or None
    request.scopes = device.scope.split() if device.scope else []
    request.device_grant = device
