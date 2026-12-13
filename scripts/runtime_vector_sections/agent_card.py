"""Vectors of the runtime-agent-card.json file: a received Agent Card's form
as the Python runtime reads it, for ``a2a_card`` (``runtime/tests/agent_card_vectors.rs``).

``cases``: a card body, as the text received (so its keys keep their order,
and a key may appear twice), and what the Python answers for it:

- ``parsed``: whether ``convert.parse_card`` reads it (protobuf's
  ``ParseDict`` into ``AgentCard``, unknown fields ignored); a card it can't
  read is ``malformed``;
- ``canonical``: the text its signatures cover
  (``a2a.utils.signing._canonicalize_agent_card``: ``MessageToDict``, the
  signatures left out, empty values dropped, RFC 8785 as ``a2a.utils._jcs``
  writes it), or ``null`` when it has none (a card nested past the
  canonicalizer's depth);
- ``signatures``: each signature's ``protected`` and ``signature`` strings.

The bodies are written out for each rule, then generated from the seed: the
card's fields under both their JSON and their proto names, with values of
every JSON type, numbers ECMAScript writes in each of its forms, text past
the BMP (its keys sorted by UTF-16 code unit), escapes, empty values, nulls,
and nesting to the parser's and the canonicalizer's limits.
"""

# ruff: noqa: PLR2004 - the seeded draws' odds and depths

import json
import logging
import random
from typing import Any

from a2a.utils._jcs import CanonicalizationError
from a2a.utils.signing import _canonicalize_agent_card

from agentconnect.a2a_adapter import convert

FILE = "runtime-agent-card.json"

# Strings that test the escapes, non-ASCII, astral characters and empties.
TEXTS = [
    "",
    "a",
    "Agent",
    "grüße",
    "日本語",
    "emoji \U0001f600",
    "\U0001d11e clef",
    'quote " and \\ backslash',
    "line\nbreak\ttab\rcr\bbs\ffeed",
    "nul \x00 unit \x1f del \x7f",
    "\u2028 \u2029 separators",
    "</script>",
]
# Keys whose UTF-16 order differs from their code point order.
KEYS = ["a", "b", "｡", "\U0001f600", "", "A", "_", "aa", "", "z\U00010000"]
NUMBERS: list[Any] = [
    0,
    -0.0,
    0.0,
    1,
    -1,
    5.0,
    0.1,
    0.5,
    1.5,
    -2.25,
    1e-7,
    1e-6,
    1.5e-7,
    123e-9,
    0.000001,
    1e16,
    1e20,
    1e21,
    1e22,
    9007199254740991,
    9007199254740992,
    9007199254740993,
    2**63,
    2**64 + 1,
    -(2**63),
    1.7976931348623157e308,
    5e-324,
    2.2250738585072014e-308,
    333333333.33333329,
    1e300,
    123456789012345680000.0,
    0.30000000000000004,
    100,
    1000000000000000.0,
    12345678901234567890,
]

# The card's fields, by message: (JSON name, proto name, kind). A kind is
# "s" (string), "b" (bool), "S" (repeated string), "m:<msg>" (message),
# "M:<msg>" (repeated message), "ms" (map of strings), "mm:<msg>" (map of
# messages), "struct".
SCHEMA: dict[str, list[tuple[str, str, str]]] = {
    "AgentCard": [
        ("name", "name", "s"),
        ("description", "description", "s"),
        ("supportedInterfaces", "supported_interfaces", "M:AgentInterface"),
        ("provider", "provider", "m:AgentProvider"),
        ("version", "version", "s"),
        ("documentationUrl", "documentation_url", "s"),
        ("capabilities", "capabilities", "m:AgentCapabilities"),
        ("securitySchemes", "security_schemes", "mm:SecurityScheme"),
        ("securityRequirements", "security_requirements", "M:SecurityRequirement"),
        ("defaultInputModes", "default_input_modes", "S"),
        ("defaultOutputModes", "default_output_modes", "S"),
        ("skills", "skills", "M:AgentSkill"),
        ("signatures", "signatures", "M:AgentCardSignature"),
        ("iconUrl", "icon_url", "s"),
    ],
    "AgentInterface": [
        ("url", "url", "s"),
        ("protocolBinding", "protocol_binding", "s"),
        ("tenant", "tenant", "s"),
        ("protocolVersion", "protocol_version", "s"),
    ],
    "AgentProvider": [("url", "url", "s"), ("organization", "organization", "s")],
    "AgentCapabilities": [
        ("streaming", "streaming", "b"),
        ("pushNotifications", "push_notifications", "b"),
        ("extensions", "extensions", "M:AgentExtension"),
        ("extendedAgentCard", "extended_agent_card", "b"),
    ],
    "AgentExtension": [
        ("uri", "uri", "s"),
        ("description", "description", "s"),
        ("required", "required", "b"),
        ("params", "params", "struct"),
    ],
    "SecurityScheme": [
        ("apiKeySecurityScheme", "api_key_security_scheme", "m:APIKeySecurityScheme"),
        ("httpAuthSecurityScheme", "http_auth_security_scheme", "m:HTTPAuthSecurityScheme"),
        ("oauth2SecurityScheme", "oauth2_security_scheme", "m:OAuth2SecurityScheme"),
        (
            "openIdConnectSecurityScheme",
            "open_id_connect_security_scheme",
            "m:OpenIdConnectSecurityScheme",
        ),
        ("mtlsSecurityScheme", "mtls_security_scheme", "m:MutualTlsSecurityScheme"),
    ],
    "APIKeySecurityScheme": [
        ("description", "description", "s"),
        ("location", "location", "s"),
        ("name", "name", "s"),
    ],
    "HTTPAuthSecurityScheme": [
        ("description", "description", "s"),
        ("scheme", "scheme", "s"),
        ("bearerFormat", "bearer_format", "s"),
    ],
    "OAuth2SecurityScheme": [
        ("description", "description", "s"),
        ("flows", "flows", "m:OAuthFlows"),
        ("oauth2MetadataUrl", "oauth2_metadata_url", "s"),
    ],
    "OAuthFlows": [
        ("authorizationCode", "authorization_code", "m:AuthorizationCodeOAuthFlow"),
        ("clientCredentials", "client_credentials", "m:ClientCredentialsOAuthFlow"),
        ("implicit", "implicit", "m:ImplicitOAuthFlow"),
        ("password", "password", "m:PasswordOAuthFlow"),
        ("deviceCode", "device_code", "m:DeviceCodeOAuthFlow"),
    ],
    "AuthorizationCodeOAuthFlow": [
        ("authorizationUrl", "authorization_url", "s"),
        ("tokenUrl", "token_url", "s"),
        ("refreshUrl", "refresh_url", "s"),
        ("scopes", "scopes", "ms"),
        ("pkceRequired", "pkce_required", "b"),
    ],
    "ClientCredentialsOAuthFlow": [
        ("tokenUrl", "token_url", "s"),
        ("refreshUrl", "refresh_url", "s"),
        ("scopes", "scopes", "ms"),
    ],
    "ImplicitOAuthFlow": [
        ("authorizationUrl", "authorization_url", "s"),
        ("refreshUrl", "refresh_url", "s"),
        ("scopes", "scopes", "ms"),
    ],
    "PasswordOAuthFlow": [
        ("tokenUrl", "token_url", "s"),
        ("refreshUrl", "refresh_url", "s"),
        ("scopes", "scopes", "ms"),
    ],
    "DeviceCodeOAuthFlow": [
        ("deviceAuthorizationUrl", "device_authorization_url", "s"),
        ("tokenUrl", "token_url", "s"),
        ("refreshUrl", "refresh_url", "s"),
        ("scopes", "scopes", "ms"),
    ],
    "OpenIdConnectSecurityScheme": [
        ("description", "description", "s"),
        ("openIdConnectUrl", "open_id_connect_url", "s"),
    ],
    "MutualTlsSecurityScheme": [("description", "description", "s")],
    "SecurityRequirement": [("schemes", "schemes", "mm:StringList")],
    "StringList": [("list", "list", "S")],
    "AgentSkill": [
        ("id", "id", "s"),
        ("name", "name", "s"),
        ("description", "description", "s"),
        ("tags", "tags", "S"),
        ("examples", "examples", "S"),
        ("inputModes", "input_modes", "S"),
        ("outputModes", "output_modes", "S"),
        ("securityRequirements", "security_requirements", "M:SecurityRequirement"),
    ],
    "AgentCardSignature": [
        ("protected", "protected", "s"),
        ("signature", "signature", "s"),
        ("header", "header", "struct"),
    ],
}


def answer(text: str) -> dict[str, Any]:
    """What the Python answers for the card body ``text``."""
    body = json.loads(text)
    parsed = convert.parse_card(body) if isinstance(body, dict) else None
    if parsed is None:
        return {"parsed": False}
    try:
        canonical: str | None = _canonicalize_agent_card(parsed)
    except CanonicalizationError:
        canonical = None
    return {
        "parsed": True,
        "canonical": canonical,
        "signatures": [[s.protected, s.signature] for s in parsed.signatures],
    }


def _json_value(rng: random.Random, depth: int) -> Any:
    """Any JSON value, as a Struct or a ListValue holds one."""
    roll = rng.random()
    if depth > 3 or roll < 0.5:
        return rng.choice([None, True, False, rng.choice(TEXTS), rng.choice(NUMBERS)])
    if roll < 0.75:
        return [_json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {rng.choice(KEYS): _json_value(rng, depth + 1) for _ in range(rng.randint(0, 3))}


def _wrong(rng: random.Random) -> Any:
    """A value of a JSON type a field may not take."""
    return rng.choice(
        [None, 0, 1.5, True, False, "x", "", [], ["x"], [None], [1], {}, {"x": 1}, [{}]]
    )


def _value(rng: random.Random, kind: str, depth: int) -> Any:  # noqa: PLR0911 - one kind a branch
    if rng.random() < 0.02:
        return _wrong(rng)
    if kind == "s":
        return rng.choice(TEXTS)
    if kind == "b":
        return rng.choice([True, False])
    if kind == "S":
        return [rng.choice(TEXTS) for _ in range(rng.randint(0, 3))]
    if kind == "ms":
        return {rng.choice(KEYS): rng.choice(TEXTS) for _ in range(rng.randint(0, 3))}
    if kind == "struct":
        return {rng.choice(KEYS): _json_value(rng, 0) for _ in range(rng.randint(0, 4))}
    tag, msg = kind.split(":")
    if tag == "m":
        return _message(rng, msg, depth + 1)
    if tag == "M":
        return [_message(rng, msg, depth + 1) for _ in range(rng.randint(0, 2))]
    return {rng.choice(KEYS): _message(rng, msg, depth + 1) for _ in range(rng.randint(0, 2))}


def _message(rng: random.Random, msg: str, depth: int) -> Any:
    out: dict[str, Any] = {}
    if depth > 4:
        return out
    fields = SCHEMA[msg]
    for json_name, proto_name, kind in rng.sample(fields, rng.randint(0, len(fields))):
        out[rng.choice([json_name, json_name, proto_name])] = _value(rng, kind, depth)
    if rng.random() < 0.1:
        out[rng.choice(["unknown", "x-ext", "[ext]", "[a.b]"])] = rng.choice(TEXTS)
    return out


def _nested_params(levels: int) -> dict[str, Any]:
    """A card whose extension's params nest ``levels`` objects deep."""
    inner: Any = 1
    for _ in range(levels):
        inner = {"k": inner}
    return {"name": "deep", "capabilities": {"extensions": [{"uri": "u", "params": inner}]}}


def _nested_list(levels: int, inner: Any = "x") -> dict[str, Any]:
    for _ in range(levels):
        inner = [inner]
    return {"name": "deep", "capabilities": {"extensions": [{"uri": "u", "params": {"l": inner}}]}}


FIXED: list[str] = [
    # The empty card, and the fields one at a time.
    "{}",
    '{"name": "A", "description": "d", "version": "1.0"}',
    '{"name": "", "description": "", "version": ""}',
    '{"documentationUrl": ""}',
    '{"documentationUrl": "", "documentation_url": "x"}',
    '{"documentation_url": "x", "documentationUrl": null}',
    '{"documentationUrl": null, "documentation_url": "y"}',
    '{"defaultInputModes": ["a"], "default_input_modes": ["b", "c"]}',
    '{"default_input_modes": ["b"], "defaultInputModes": null}',
    '{"name": "a", "name": "b"}',
    '{"capabilities": {"streaming": false}}',
    '{"capabilities": {"streaming": false, "pushNotifications": false, '
    '"extendedAgentCard": false}}',
    '{"capabilities": {"streaming": "true"}}',
    '{"capabilities": {"streaming": 1}}',
    '{"capabilities": {"extensions": [{"uri": "u", "required": false}]}}',
    '{"capabilities": {"extensions": [{"uri": "u", "required": true, '
    '"params": {"n": null, "e": "", "l": [], "o": {}, "f": false, "z": 0}}]}}',
    '{"capabilities": {"extensions": [null]}}',
    '{"capabilities": {"extensions": ["x"]}}',
    '{"capabilities": {"extensions": "abc"}}',
    '{"capabilities": "abc"}',
    '{"capabilities": "streaming"}',
    '{"capabilities": []}',
    '{"capabilities": ["x", "y"]}',
    '{"capabilities": ["streaming"]}',
    '{"capabilities": [1]}',
    '{"capabilities": [null]}',
    '{"capabilities": [{}]}',
    '{"capabilities": 1}',
    '{"capabilities": true}',
    '{"capabilities": null}',
    '{"provider": {}}',
    '{"provider": {"url": "u", "organization": "o"}}',
    '{"provider": {"[ext]": 1}}',
    '{"provider": {"[ext]\\n": 1}}',
    '{"provider": {"[a.b_c9]": 1}}',
    '{"provider": {"[]": 1}}',
    '{"provider": {"[a-b]": 1}}',
    '{"provider": {"x[ext]": 1}}',
    '{"[ext]": 1}',
    '{"name": 1}',
    '{"name": ["a"]}',
    '{"name": {"a": 1}}',
    '{"name": true}',
    '{"name": null}',
    '{"defaultInputModes": "a"}',
    '{"defaultInputModes": [null]}',
    '{"defaultInputModes": [1]}',
    '{"defaultInputModes": {"a": "b"}}',
    '{"skills": [{"id": "s", "name": "n", "tags": ["t"], "examples": ["e"]}]}',
    '{"skills": [{"securityRequirements": [{"schemes": {"b": {"list": ["x"]}}}]}]}',
    '{"securityRequirements": [{"schemes": {"b": {"list": []}}}]}',
    '{"securityRequirements": [{"schemes": {"b": null}}]}',
    '{"securityRequirements": [{"schemes": {"b": "x"}}]}',
    '{"securityRequirements": [{"schemes": {"b": 1}}]}',
    '{"securityRequirements": [{"schemes": ["b"]}]}',
    '{"securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}}}',
    '{"securitySchemes": {"k": {"apiKeySecurityScheme": {"name": "n"}, "mtlsSecurityScheme": {}}}}',
    '{"securitySchemes": {"k": {"apiKeySecurityScheme": {"name": "n"}, '
    '"api_key_security_scheme": {"location": "l"}}}}',
    '{"securitySchemes": {"k": {"apiKeySecurityScheme": {"name": "n"}, '
    '"mtlsSecurityScheme": null}}}',
    '{"securitySchemes": {"k": {"apiKeySecurityScheme": {"name": "n"}, '
    '"apiKeySecurityScheme": null}}}',
    '{"securitySchemes": {"k": {"mtlsSecurityScheme": null, '
    '"apiKeySecurityScheme": {"name": "n"}}}}',
    '{"securitySchemes": {"k": {"apiKeySecurityScheme": null}}}',
    '{"securitySchemes": {"k": {}}}',
    '{"securitySchemes": {"k": null}}',
    '{"securitySchemes": {"k": "x"}}',
    '{"securitySchemes": {"k": {"oauth2SecurityScheme": {"flows": {"implicit": '
    '{"authorizationUrl": "a", "scopes": {"read": "r", "w": ""}}}}}}}',
    '{"securitySchemes": {"k": {"oauth2SecurityScheme": {"flows": {"implicit": {}, '
    '"password": {}}}}}}',
    '{"securitySchemes": {"k": {"oauth2SecurityScheme": {"flows": {"deviceCode": '
    '{"scopes": {"a": null}}}}}}}',
    '{"securitySchemes": {"k": {"oauth2SecurityScheme": {"flows": {"deviceCode": '
    '{"scopes": {"a": 1}}}}}}}',
    '{"securitySchemes": {"k": {"oauth2SecurityScheme": {"flows": {"authorizationCode": '
    '{"pkceRequired": true}}}}}}',
    '{"securitySchemes": "x"}',
    '{"securitySchemes": ["x"]}',
    '{"signatures": [{"protected": "p", "signature": "s", "header": {"kid": "k"}}]}',
    '{"name": "a", "signatures": [{"protected": "p", "signature": "s"}, '
    '{"protected": "q", "signature": "t"}]}',
    '{"signatures": [{"header": "x"}]}',
    '{"signatures": [{"header": null}]}',
    '{"signatures": []}',
    '{"signatures": null}',
    '{"signatures": [null]}',
    '{"iconUrl": "\\ud83d\\ude00"}',
    '{"description": "\\u0000\\u001f\\u007f\\u0080\\u00ff\\u2028"}',
    '{"capabilities": {"extensions": [{"params": {"\\ud83d\\ude00": 1, "\\uff61": 2, '
    '"\\ue000": 3, "a": 4, "": 5}}]}}',
    '{"capabilities": {"extensions": [{"params": "x"}]}}',
    '{"capabilities": {"extensions": [{"params": ["x"]}]}}',
    '{"capabilities": {"extensions": [{"params": 1}]}}',
]


def vectors(gen):
    rng = random.Random(gen.SEED + 8811)  # noqa: S311 - test vectors, not secrets
    texts = list(FIXED)
    numbers = {f"n{i}": n for i, n in enumerate(NUMBERS)}
    texts.append(json.dumps({"capabilities": {"extensions": [{"uri": "u", "params": numbers}]}}))
    for n in NUMBERS:
        texts.append(json.dumps({"capabilities": {"extensions": [{"params": {"v": [n]}}]}}))
    # The parser's limit (100 messages deep) and the canonicalizer's (128).
    for levels in (40, 45, 46, 47, 48, 60, 61, 62, 63, 64, 120, 123, 124, 125, 126, 127):
        texts.append(json.dumps(_nested_params(levels)))
        texts.append(json.dumps(_nested_list(levels)))
    # An empty list or object innermost: its own frame is what passes the
    # limit, or not.
    for levels in range(44, 51):
        texts.append(json.dumps(_nested_list(levels, [])))
        texts.append(json.dumps(_nested_list(levels, {})))
        # Under a signature's header a Value sits one message higher, so a
        # list's own frame is the one past the limit.
        nested: Any = []
        for _ in range(levels):
            nested = [nested]
        texts.append(json.dumps({"signatures": [{"header": {"l": nested}}]}))
        # And an object's own frame (a Struct in a Value).
        nested = {}
        for _ in range(levels):
            nested = {"k": nested}
        texts.append(json.dumps({"signatures": [{"header": {"k": nested}}]}))
    for _ in range(400):
        texts.append(json.dumps(_message(rng, "AgentCard", 0), ensure_ascii=rng.random() < 0.5))
    # The SDK warns of every card that isn't spec-compliant: not this run's
    # concern, and not the generator's output.
    signing_log = logging.getLogger("a2a.utils.signing")
    level = signing_log.level
    signing_log.setLevel(logging.ERROR)
    try:
        cases = [{"body": text, **answer(text)} for text in texts]
    finally:
        signing_log.setLevel(level)
    return {
        "about": (
            "A received Agent Card's form as the Python runtime reads it: "
            "whether parse_card reads its body, the canonical text its "
            "signatures cover, and the signatures' parts."
        ),
        "cases": cases,
    }
