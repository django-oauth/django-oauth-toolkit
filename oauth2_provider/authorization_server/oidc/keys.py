"""The RSA keys of the OpenID Provider.

``OIDC_RSA_PRIVATE_KEY`` signs RS256 ID Tokens, so it has to be an RSA private key. The
entries of ``OIDC_RSA_PRIVATE_KEYS_INACTIVE`` are only published in the JWKS document, so
that ID Tokens signed before a key rotation still verify; the public half of a retired key
is enough for that.

The ``oauth2_provider.E009`` system check and ``JwksInfoView`` read both settings through
these functions, so they agree on what is usable.
"""

from array import array
from collections import UserString
from collections.abc import Iterator

from cryptography.exceptions import UnsupportedAlgorithm
from django.utils.functional import Promise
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
    The entries of ``OIDC_RSA_PRIVATE_KEYS_INACTIVE``, from anything that can be iterated
    more than once. ``None``, and a string or bytes value that is empty or only
    whitespace, mean there are none.

    Raises :class:`ValueError` naming the type for a value that would not be read as a
    list of keys: a single key given as text or as bytes, which would be read one
    character at a time; an iterator, such as a generator or what ``map`` returns, which
    the first reader would use up, leaving nothing for the next one; and a value that
    cannot be iterated.
    """
    if value is None:
        return []
    if isinstance(value, _TEXT_OR_BINARY) or _is_lazy_text(value):
        if not _as_text_or_bytes(value).strip():
            return []
        raise ValueError(f"not {_type_name(value)}")
    if isinstance(value, Iterator):
        raise ValueError(f"not {_type_name(value)}")
    try:
        return list(value)
    except TypeError:
        raise ValueError(f"not {_type_name(value)}") from None


# One string or one run of bytes.
_TEXT_OR_BINARY = (str, bytes, bytearray, memoryview, array, UserString)


def _is_lazy_text(value: object) -> bool:
    # A Promise is any Django lazy object. `lazystr()` gives a string, `lazy(load, list)()` a list.
    return isinstance(value, Promise) and hasattr(value, "strip")


def _as_text_or_bytes(value: object) -> str | bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, array):
        return value.tobytes()
    return str(value)


def _type_name(value: object) -> str:
    # A lazy string's class is Django's internal `__proxy__`, which tells an operator nothing.
    return "lazy string" if _is_lazy_text(value) else type(value).__name__
