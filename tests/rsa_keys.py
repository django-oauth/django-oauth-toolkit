"""Values of `OIDC_RSA_PRIVATE_KEY` that are not a usable RSA private key."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519

from . import presets


def _private_pem(key, encryption=None) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        encryption or serialization.NoEncryption(),
    ).decode()


def _rsa_key(pem=None):
    return serialization.load_pem_private_key(
        (pem or presets.OIDC_SETTINGS_RW["OIDC_RSA_PRIVATE_KEY"]).encode(), password=None
    )


def rsa_public_pem(pem=None) -> str:
    """The public half of an RSA private key, the active one by default."""
    public_key = _rsa_key(pem).public_key()
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


# An SM2 private key (`openssl genpkey -algorithm SM2`), made for these tests only. The
# `cryptography` package parses the PEM but does not support the curve, and says so with
# `UnsupportedAlgorithm` rather than `ValueError`. It cannot generate one either, hence the literal.
_SM2_PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBG0wawIBAQQgUBAkc91Amy2BS+Tx
iGNps5GCRqnOgOuH0SqqgGXGicShRANCAAReDOhbn/4RVXd/trmaa/rj0bd+nXOx
Ow5zl6Lo3iw7OIPe+R1RTEnfbrcjnr6JI36/O1CkYktI0kd+E/psep4f
-----END PRIVATE KEY-----
"""

_USABLE = presets.OIDC_SETTINGS_RW["OIDC_RSA_PRIVATE_KEY"]

# The same key as it may reach the setting from a file or an environment variable.
USABLE_RSA_PRIVATE_KEYS = {
    "as_generated": _USABLE,
    "crlf_line_endings": _USABLE.replace("\n", "\r\n"),
    "no_final_newline": _USABLE.rstrip("\n"),
    # No spaces before the armor: `cryptography` 41 rejects them, later versions accept them.
    "surrounding_whitespace": "\n" + _USABLE + "  \n",
}

# Built on demand: generating a key at import time would slow every test run down.
UNUSABLE_RSA_PRIVATE_KEYS = {
    "blank": lambda: " ",
    "not_pem": lambda: "not a pem",
    # An environment variable that kept the two characters `\n` where the line breaks were.
    "escaped_newlines": lambda: _USABLE.replace("\n", "\\n"),
    "body_without_pem_armor": lambda: "".join(_USABLE.strip().splitlines()[1:-1]),
    "truncated_pem": lambda: "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
    "not_a_private_key": lambda: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
    "encrypted": lambda: _private_pem(_rsa_key(), serialization.BestAvailableEncryption(b"secret")),
    "dsa": lambda: _private_pem(dsa.generate_private_key(1024)),
    "ec": lambda: _private_pem(ec.generate_private_key(ec.SECP256R1())),
    "ed25519": lambda: _private_pem(ed25519.Ed25519PrivateKey.generate()),
    "sm2": lambda: _SM2_PRIVATE_KEY,
    "rsa_public_key": rsa_public_pem,
    "bytes": lambda: presets.OIDC_SETTINGS_RW["OIDC_RSA_PRIVATE_KEY"].encode(),
    "not_a_string": lambda: 12345,
}


class ReiterableKeys:
    """Keys that can be iterated any number of times and are nothing else, as a QuerySet is."""

    def __init__(self, keys):
        self._keys = keys

    def __iter__(self):
        return iter(self._keys)


# An inactive key is only published, never used to sign, so its public half is enough.
UNUSABLE_INACTIVE_RSA_KEYS = {
    name: build for name, build in UNUSABLE_RSA_PRIVATE_KEYS.items() if name != "rsa_public_key"
}
