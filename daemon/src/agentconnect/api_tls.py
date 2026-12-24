"""TLS for the local API on loopback TCP, with a pinned certificate (SR-08).

On TCP any local user can bind the port while the daemon is down, so the
clients authenticate the daemon before sending anything. This is the client's
side. The node (``runtime/src/api_server/tls.rs``) keeps a self-signed
certificate and its key in the data directory, with the certificate's SHA-256
next to the API tokens:

* ``api-tls.crt``: the certificate (ECDSA P-256, ``127.0.0.1`` and
  ``localhost``), PEM. ``curl --cacert`` takes it.
* ``api-tls.key``: its private key, PKCS#8 PEM.
* ``api-tls.sha256``: the certificate's SHA-256 (of the DER), in hex.

All three are 0600 and owned by the daemon's user; a looser one stops the
start, as a loose token file does. The certificate is valid for 90 days and
replaced 30 days before its expiry, when the daemon starts and while it runs;
it is also replaced when a file is missing or damaged, or when the key,
certificate and fingerprint don't belong together. Deleting the three files and
restarting rotates it on demand.

Clients read the certificate and fingerprint from the directory they read
the token from, on every connection, so a rotation needs no new client.
They trust only that certificate (chain, ``127.0.0.1`` and dates checked by
OpenSSL) and compare the presented certificate's SHA-256 with the
fingerprint before writing a byte (:mod:`agentconnect.sockets`).
"""

from __future__ import annotations

import hashlib
import hmac
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CERT_FILE = "api-tls.crt"
FINGERPRINT_FILE = "api-tls.sha256"
HOST = "127.0.0.1"


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class PinError(Exception):
    """The presented certificate isn't the pinned one."""


@dataclass(frozen=True)
class Pin:
    """What a client trusts: the context and the expected SHA-256."""

    context: ssl.SSLContext
    digest: bytes


def read_pin(token_dir: Path) -> Pin:
    """The certificate and fingerprint in ``token_dir``, as a client context
    that trusts only that certificate. Raises ``FileNotFoundError`` when
    there is none, :class:`PinError` when the two don't match."""
    pem = (token_dir / CERT_FILE).read_text(encoding="ascii")
    pinned = (token_dir / FINGERPRINT_FILE).read_text(encoding="ascii").strip()
    try:
        der = ssl.PEM_cert_to_DER_cert(pem)
    except ValueError:
        msg = f"{token_dir / CERT_FILE} is not a certificate"
        raise PinError(msg) from None
    if not hmac.compare_digest(fingerprint(der), pinned):
        msg = f"the certificate and {FINGERPRINT_FILE} in {token_dir} don't match"
        raise PinError(msg)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # hostname and chain checked
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata=der)
    return Pin(ctx, bytes.fromhex(pinned))


def check_peer(ssl_object: Any, pin: Pin) -> None:
    """Raise :class:`PinError` unless the connection's certificate is the
    pinned one."""
    der = ssl_object.getpeercert(True)
    if der is None or not hmac.compare_digest(hashlib.sha256(der).digest(), pin.digest):
        msg = "the server's certificate is not the pinned one"
        raise PinError(msg)
