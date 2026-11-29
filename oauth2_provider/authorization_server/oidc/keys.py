"""The RSA keys of the OpenID Provider.

``OIDC_RSA_PRIVATE_KEY`` signs RS256 ID Tokens, so it has to be an RSA private key. The
entries of ``OIDC_RSA_PRIVATE_KEYS_INACTIVE`` are only published in the JWKS document, so
that ID Tokens signed before a key rotation still verify; the public half of a retired key
is enough for that.

The ``oauth2_provider.E009`` system check and ``JwksInfoView`` read both settings through
these functions, so they agree on what is usable.
"""

from cryptography.exceptions import UnsupportedAlgorithm
from jwcrypto import jwk
from jwcrypto.common import JWException

from oauth2_provider.core.utils import jwk_from_pem


def rsa_jwk_from_pem(pem_string: object, *, private: bool) -> jwk.JWK:
    """
    The RSA key in *pem_string*. With *private*, as the signing key has to be, it must be
    a private key; otherwise its public half is accepted too.

    Raises :class:`ValueError` naming the reason when it is anything else: not a string,
    not a PEM key, an encrypted key, a key of another type (`jwk_from_pem` accepts EC and
    OKP keys too), or, with *private*, a public key. The message never includes the key.
    """
    try:
        key = jwk_from_pem(pem_string)
    except (JWException, UnsupportedAlgorithm, ValueError, TypeError, AttributeError) as exc:
        # ValueError: not a PEM key. TypeError: the key is encrypted, or the value is not
        # hashable. AttributeError: the value is not a string. JWException: a key type
        # jwcrypto does not handle, such as DSA. UnsupportedAlgorithm: a key type the
        # `cryptography` package does not handle, such as SM2.
        raise ValueError(f"it could not be loaded ({type(exc).__name__}: {exc})") from exc
    if key.get("kty") != "RSA":
        raise ValueError(f"its key type is {key.get('kty')}, not RSA")
    if private and not key.has_private:
        raise ValueError("it is a public key")
    return key


def inactive_rsa_keys(value: object) -> list:
    """
    The entries of ``OIDC_RSA_PRIVATE_KEYS_INACTIVE``, from any collection of keys.
    ``None`` means there are none.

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
