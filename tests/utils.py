import base64
import json
from unittest import mock
from urllib.parse import urlencode

from jwcrypto import jws

from oauth2_provider.oauth2_validators import _MAX_AUDIENCES, OAuth2Validator


#: The media type RFC 6749 section 3.2 (and the specs that reuse it) require for the
#: request bodies of the token, revocation, introspection, device authorization and
#: pushed authorization request endpoints.
FORM_URLENCODED = "application/x-www-form-urlencoded"


def get_basic_auth_header(user, password):
    """
    Return a dict containing the correct headers to set to make HTTP Basic
    Auth request
    """
    user_pass = "{0}:{1}".format(user, password)
    auth_string = base64.b64encode(user_pass.encode("utf-8"))
    auth_headers = {
        "HTTP_AUTHORIZATION": "Basic " + auth_string.decode("utf-8"),
    }

    return auth_headers


def post_form(client, path, data=None, **extra):
    """
    POST ``data`` to ``path`` as an ``application/x-www-form-urlencoded`` body.

    Use this for requests to the token, revocation, introspection, device authorization
    and pushed authorization request endpoints, whose bodies the specifications define
    as form-encoded. Django's test client encodes a dict as ``multipart/form-data`` by
    default, which is rejected with HTTP 415 once ``REQUIRE_FORM_ENCODED_REQUEST_BODY``
    is enabled and warns until then; the pytest configuration turns that warning into
    an error, so a test that posts a dict to these endpoints fails. Sequence values are
    sent as repeated parameters, as the multipart encoding did.
    """
    # The test client only sets the Content-Type header for a non-empty body, so set it
    # directly to keep an empty form body form-encoded too.
    extra.setdefault("CONTENT_TYPE", FORM_URLENCODED)
    return client.post(path, data=urlencode(data or {}, doseq=True), content_type=FORM_URLENCODED, **extra)


def spy_on(meth):
    """
    Util function to add a spy onto a method of a class.
    """
    spy = mock.MagicMock()

    def wrapper(self, *args, **kwargs):
        spy(self, *args, **kwargs)
        return_value = meth(self, *args, **kwargs)
        spy.returned = return_value
        return return_value

    wrapper.spy = spy
    return wrapper


def _unsigned_jws(payload: bytes) -> str:
    """Compact JWS with an HS256 header, the given raw payload and a dummy signature."""

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    return ".".join([b64(b'{"alg": "HS256"}'), b64(payload), b64(b"signature")])


def _json_serialization(header: dict, payload: object) -> str:
    """
    Flattened JSON serialization of a JWS with the given protected header, in which the
    `payload` member holds the JSON value *payload* itself rather than an encoded one.

    With ``"b64": false`` in the header (:rfc:`7797`), `jwcrypto.jws.JWS` keeps the payload
    as the JSON type that was sent: the claims arrive as a `str` rather than as the bytes
    their base64url member decodes to, and a payload of another type is not claims at all.
    """

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    return json.dumps(
        {
            "protected": b64(json.dumps(header).encode()),
            "payload": payload,
            "signature": b64(b"signature"),
        }
    )


NESTED_TOO_DEEP = 100000

# Bearer tokens that cannot be parsed, or whose claims have the wrong shape (#1949), or that no
# ID Token of this OP can be (#1974).
MALFORMED_JWTS = {
    "not_a_jws": "abc",
    "payload_not_json": _unsigned_jws(b"not json"),
    "payload_not_an_object": _unsigned_jws(b"1"),
    "payload_not_utf8": _unsigned_jws(b"\xff\xfe"),
    # Deep nesting overflows the JSON parser's recursion limit. Balanced, so a parser that
    # follows it all gets a list, not invalid JSON; on Python 3.14 the limit grows with the
    # thread's stack, so `test_get_key_for_token_recursion_error` covers the branch directly.
    "payload_nested_too_deep": _unsigned_jws(b"[" * NESTED_TOO_DEEP + b"]" * NESTED_TOO_DEEP),
    "aud_not_a_string": _unsigned_jws(b'{"aud": 5}'),
    "aud_list_not_strings": _unsigned_jws(b'{"aud": [5]}'),
    # JSON escapes that give a `str` no database lookup can take.
    "aud_nul": _unsigned_jws(rb'{"aud": "a\u0000b"}'),
    "aud_lone_surrogate": _unsigned_jws(rb'{"aud": "a\ud800b"}'),
    # A JSON serialization with no `payload` member: `jws.JWS` parses it, but has no payload.
    "json_serialization_without_payload": json.dumps(
        {
            "protected": _unsigned_jws(b"").split(".")[0],
            "signature": _unsigned_jws(b"").split(".")[2],
        }
    ),
    # A JSON serialization whose header sets "b64": false keeps the payload as the JSON value
    # that was sent: a string can be parsed as claims, and any other type cannot (#1974).
    "json_serialization_payload_not_a_string": _json_serialization({"alg": "HS256", "b64": False}, 5),
    "json_serialization_string_payload": _json_serialization({"alg": "HS256", "b64": False}, '{"aud": "x"}'),
    # More `aud` members than a token naming applications of this OP can carry: the lookup it
    # becomes passes the database one bound parameter for every member (#1974).
    "aud_list_too_long": _unsigned_jws(
        json.dumps({"aud": [f"client-id-{i}" for i in range(_MAX_AUDIENCES + 1)]}).encode()
    ),
}

# The third shape in #1974, a correctly signed token whose `jti` is not a UUID, cannot be collected
# here: it needs the OP key to sign, so the tests that use it build it.


def unsigned_jws_for_audience(client_id: str, compact: bool = True) -> str:
    """
    JWS with a dummy signature whose `aud` is `client_id`, so that it gets past the audience
    lookup when an application has that client_id. `compact=False` gives the flattened JSON
    serialization, which `jwcrypto.jws.JWS` parses and `jwcrypto.jwt.JWT` refuses.
    """
    token = _unsigned_jws(json.dumps({"aud": client_id}).encode())
    if compact:
        return token
    protected, payload, signature = token.split(".")
    return json.dumps({"protected": protected, "payload": payload, "signature": signature})


class KeyLookupBeforeIssue1949Validator(OAuth2Validator):
    """
    Overrides `_get_key_for_token` with the body it had before #1949, as a project may have.
    It raises on a token it cannot parse and on an application without a usable key.
    """

    def _get_key_for_token(self, token):
        unverified_token = jws.JWS()
        unverified_token.deserialize(token)
        claims = json.loads(unverified_token.objects["payload"].decode("utf-8"))
        if "aud" not in claims:
            return None
        application = self._get_client_by_audience(claims["aud"])
        if application:
            return application.jwk_key


# What RP-Initiated Logout and a protected resource may be handed instead of an ID Token.
UNVERIFIABLE_TOKENS = {"plain_text": "Not a Valid ID Token.", **MALFORMED_JWTS}
