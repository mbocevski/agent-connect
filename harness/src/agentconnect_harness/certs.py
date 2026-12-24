"""The local API's TLS files for a test's own server, made as the node makes them
(``runtime/src/api_server/tls.rs``)."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agentconnect.api_tls import CERT_FILE, FINGERPRINT_FILE, fingerprint

KEY_FILE = "api-tls.key"
#: How long the node's certificate is valid, and how long before its end the node
#: replaces it.
LIFETIME = timedelta(days=90)
RENEW_BEFORE = timedelta(days=30)


def make_certificate(data_dir: Path, now: datetime) -> str:
    """A new certificate in ``data_dir``, valid from ``now``, with its key and
    pin, in place of the ones there. Returns the fingerprint."""
    key = ec.generate_private_key(ec.SECP256R1())
    public = key.public_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agentconnectd")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + LIFETIME)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
        .sign(key, hashes.SHA256())
    )
    pin = fingerprint(cert.public_bytes(Encoding.DER))
    for file, data in (
        (KEY_FILE, key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())),
        (CERT_FILE, cert.public_bytes(Encoding.PEM)),
        (FINGERPRINT_FILE, f"{pin}\n".encode("ascii")),
    ):
        path = data_dir / file
        path.touch(mode=0o600)
        path.write_bytes(data)
    return pin
