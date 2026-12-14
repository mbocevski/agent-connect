"""Vectors of the runtime-relay-proxy.json file: which proxy, if any, the
Python runtime's two relay clients take from the environment, for
``platform::proxy`` (``runtime/tests/relay_proxy_vectors.rs``).

The relay's WebSocket (``RelayLink``) connects with ``websockets``'
``proxy=True`` off loopback: ``websockets.proxy.get_proxy`` reads
``urllib.request.getproxies()`` (``wss``, then ``socks``, then ``https``)
and ``urllib.request.proxy_bypass`` (``NO_PROXY``), then ``parse_proxy``
reads the proxy (``InvalidProxy`` when it can't). Its REST client
(``RelayRest``) runs ``httpx`` with ``trust_env`` off loopback:
``httpx._utils.get_environment_proxies`` (``https``, then ``all``, its own
``NO_PROXY`` patterns). A loopback relay is reached directly by both
(``relay.on_loopback``), whatever the environment.

Every environment is tried with every relay URL. To keep the file small,
each is written once: ``envs`` (the proxy variables, in either case, and
``REQUEST_METHOD``), ``urls``, the distinct ``outcomes``, and
``table``, where ``table[e][u]`` is the index in ``outcomes`` of what
the clients do with ``envs[e]`` and ``urls[u]``. An outcome is what each
client does (``ws``, ``rest``, and ``rust_rest`` where the Rust is meant to
differ):
``direct``; the proxy (``scheme``, ``host``, ``port``, and the
``Proxy-Authorization`` header the client sends, or ``null``); or what it
raises. The credentials are drawn from the seed. Neither SOCKS library is
installed, so a SOCKS proxy fails in both clients: the WebSocket when it
connects, the REST client when it is built.
"""

import base64
import json
import os
import random
import ssl
import urllib.parse
from typing import Any

import httpx
from websockets.proxy import get_proxy, parse_proxy
from websockets.uri import parse_uri

from agentconnect.relay import on_loopback

FILE = "runtime-relay-proxy.json"

# Every variable either client reads, in both cases.
NAMES = ("http", "https", "ws", "wss", "socks", "all", "no")
VARIABLES = (
    [f"{n}_proxy" for n in NAMES] + [f"{n.upper()}_PROXY" for n in NAMES] + ["REQUEST_METHOD"]
)

URLS = [
    "wss://relay.example.org",
    "wss://relay.example.org:8443",
    "wss://relay.example.org:443",
    "wss://Relay.Example.Org",
    "wss://203.0.113.5",
    "wss://[2001:db8::1]:443",
    "wss://a.internal",
    "wss://example.org",
    "wss://xexample.org",
    "ws://localhost:8080",
    "ws://127.0.0.1:8080",
    "ws://[::1]:8080",
    "wss://127.0.0.2",
    "wss://127.8.9.10",
    "wss://127.255.255.254:9443",
    "wss://128.0.0.1",
    "ws://localhost.example.org",
    "ws://192.0.2.7:8080",
    "ws://[2001:db8::1]",
    "ws://[::127.0.0.1]",
    "ws://[::ffff:192.0.2.7]",
    "wss://[::ffff:127.0.0.1]",
    "wss://LocalHost:9443",
    "wss://user:pw@relay.example.org",
    "ws://relay.example.org:8080",
    "wss://relay.example.org/v0?x=1#y",
    "wss://relay.example.org:",
    "wss://relay.example.org:abc",
    "wss://relay.example.org:99999",
    "wss://[2001:db8::1",
    "wss://",
]


def _rest_url(ws_url: str) -> str:
    """The REST base the relay client derives from the relay URL."""
    return "https" + ws_url[3:] if ws_url.startswith("wss") else "http" + ws_url[2:]


def _ws(url: str) -> dict[str, Any]:
    if on_loopback(url):
        return {"direct": True}
    try:
        uri = parse_uri(url)
    except Exception as e:
        return {"raises": type(e).__name__}
    chosen = get_proxy(uri)
    if chosen is None:
        return {"direct": True}
    try:
        proxy = parse_proxy(chosen)
    except Exception as e:
        return {"raises": type(e).__name__}
    auth = None
    if proxy.user_info is not None:
        user, password = proxy.user_info
        auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"proxy": {"scheme": proxy.scheme, "host": proxy.host, "port": proxy.port, "auth": auth}}


# One TLS context for every client built here: the proxy a client takes
# doesn't depend on it, and loading the trust store for each one is slow.
_TLS = ssl.create_default_context()


def _client() -> httpx.AsyncClient | str:
    """The REST client under the current environment, as `RelayRest` builds
    it (`trust_env`), or the name of what building it raises."""
    try:
        return httpx.AsyncClient(trust_env=True, verify=_TLS)
    except Exception as e:
        return type(e).__name__


def _rest(client: httpx.AsyncClient | str, url: str) -> dict[str, Any]:
    if on_loopback(url):
        return {"direct": True}
    if isinstance(client, str):
        return {"raises": client}
    try:
        transport = client._transport_for_url(httpx.URL(url))  # the mount httpx picks
    except Exception as e:
        return {"raises": type(e).__name__}
    if transport is client._transport:
        return {"direct": True}
    # The proxy transport httpx mounted: its pool is httpcore's proxy pool.
    pool = getattr(transport, "_pool")  # noqa: B009 - a private attribute the type doesn't name
    proxy_url = pool._proxy_url
    auth = None
    for name, value in pool._proxy_headers:
        if name.lower() == b"proxy-authorization":
            auth = value.decode()
    scheme = proxy_url.scheme.decode()
    port = proxy_url.port or (443 if scheme == "https" else 80)
    return {
        "proxy": {"scheme": scheme, "host": proxy_url.host.decode(), "port": port, "auth": auth}
    }


def _environments(rng: random.Random) -> list[dict[str, str]]:
    user = "u" + "".join(rng.choice("abcdefgh") for _ in range(6))
    word = "".join(rng.choice("abcdefgh0123") for _ in range(10))
    # Credentials with characters a URL percent-encodes.
    coded = f"{urllib.parse.quote(user + '@x', safe='')}:{urllib.parse.quote(word + ':/', safe='')}"
    plain = "http://proxy.example.org:3128"
    other = "http://other.example.org:8080"
    envs: list[dict[str, str]] = [
        {},
        {"HTTPS_PROXY": plain},
        {"https_proxy": plain},
        {"HTTPS_PROXY": other, "https_proxy": plain},
        {"HTTP_PROXY": plain},
        {"http_proxy": plain},
        {"ALL_PROXY": plain},
        {"all_proxy": plain},
        {"WSS_PROXY": plain},
        {"wss_proxy": plain, "HTTPS_PROXY": other},
        {"WS_PROXY": plain},
        {"SOCKS_PROXY": "proxy.example.org:1080"},
        {"socks_proxy": "http://proxy.example.org:1080", "HTTPS_PROXY": other},
        {"HTTPS_PROXY": other, "ALL_PROXY": plain},
        {"HTTP_PROXY": plain, "REQUEST_METHOD": "GET"},
        # A proxy the REST client can't build fails it for every URL, unless
        # the CGI rule drops it (only the uppercase one).
        {"HTTP_PROXY": "socks5://proxy.example.org:1080"},
        {"HTTP_PROXY": "socks5://proxy.example.org:1080", "REQUEST_METHOD": "GET"},
        {"http_proxy": "ftp://proxy.example.org", "REQUEST_METHOD": "GET"},
        {"HTTP_PROXY": "ftp://proxy.example.org", "REQUEST_METHOD": ""},
        {"HTTPS_PROXY": plain, "REQUEST_METHOD": "GET"},
        {"https_proxy": "https://proxy.example.org"},
        {"https_proxy": "http://proxy.example.org"},
        {"https_proxy": "proxy.example.org:3128"},
        {"https_proxy": "socks5://proxy.example.org:1080"},
        {"https_proxy": "socks5h://proxy.example.org:1080"},
        {"https_proxy": "ftp://proxy.example.org"},
        {"https_proxy": f"http://{coded}@proxy.example.org:3128"},
        {"https_proxy": f"http://{user}@proxy.example.org:3128"},
        {"https_proxy": f"http://{user}:@proxy.example.org:3128"},
        {"https_proxy": "http://proxy.example.org:3128/path"},
        {"https_proxy": "http://proxy.example.org:3128/"},
        {"https_proxy": "http://proxy.example.org:3128?q=1"},
        {"https_proxy": "http://[2001:db8::2]:3128"},
        {"https_proxy": "http://Proxy.Example.Org:3128"},
        {"https_proxy": ""},
        {"https_proxy": " "},
        {"https_proxy": "http://proxy.example.org:3128#frag"},
        {"https_proxy": "http://proxy.example.org:3128?"},
        {"https_proxy": "http://proxy.example.org:3128;p"},
        {"https_proxy": "http://proxy.example.org:99999"},
        {"https_proxy": "http://proxy.example.org:x"},
        {"https_proxy": "http://:3128"},
        {"https_proxy": "http://[2001:db8::2"},
        {"WS_PROXY": plain, "HTTP_PROXY": other},
        {"HTTP_PROXY": plain, "https_proxy": other},
    ]
    for no in [
        "*",
        "relay.example.org",
        "RELAY.EXAMPLE.ORG",
        ".example.org",
        "example.org",
        "relay.example.org:443",
        "relay.example.org:8443",
        "203.0.113.5",
        "203.0.113.0/24",
        "2001:db8::1",
        "[2001:db8::1]",
        "a.internal, other.example.net",
        " relay.example.org ,x",
        ".internal",
        "internal",
        "localhost",
        ".",
        "",
        "*.example.org",
        "https://relay.example.org",
        "all://*example.org",
        "https://*",
        "://relay.example.org",
        ",relay.example.org",
        "a.internal,a.internal",
        "relay.example.org,relay.example.org",
        "[2001:db8::1",
        "localhost:8080",
        "https://relay.example.org:8443",
        "all://relay.example.org:443",
    ]:
        envs.append({"HTTPS_PROXY": plain, "NO_PROXY": no})
        envs.append({"https_proxy": plain, "ALL_PROXY": other, "no_proxy": no})
    envs.append({"HTTPS_PROXY": plain, "NO_PROXY": "relay.example.org", "no_proxy": ""})
    envs.append({"WSS_PROXY": plain, "NO_PROXY": "relay.example.org"})
    return envs


def vectors(gen: Any) -> dict[str, Any]:
    rng = random.Random(gen.SEED + 9100)  # noqa: S311 - test vectors, not secrets
    saved = {k: os.environ[k] for k in VARIABLES if k in os.environ}
    envs: list[dict[str, str]] = []
    outcomes: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    table: list[list[int]] = []
    try:
        for env in _environments(rng):
            envs.append(env)
            row: list[int] = []
            for k in VARIABLES:
                os.environ.pop(k, None)
            os.environ.update(env)
            client = _client()
            for url in URLS:
                rest = _rest_url(url)
                outcome = {"ws": _ws(url), "rest": _rest(client, rest)}
                # httpx keeps a proxy port past 65535 and fails to connect
                # to it; the Rust runtime refuses it before dialling.
                if outcome["rest"].get("proxy", {}).get("port", 0) > 65535:  # noqa: PLR2004 - the largest port
                    outcome["rust_rest"] = {"raises": "InvalidURL"}
                key = json.dumps(outcome, sort_keys=True)
                if key not in index:
                    index[key] = len(outcomes)
                    outcomes.append(outcome)
                row.append(index[key])
            table.append(row)
    finally:
        for k in VARIABLES:
            os.environ.pop(k, None)
        os.environ.update(saved)
    return {
        "about": "Which proxy the relay's WebSocket and REST clients take from the environment.",
        "envs": envs,
        "urls": URLS,
        "outcomes": outcomes,
        "table": table,
    }
