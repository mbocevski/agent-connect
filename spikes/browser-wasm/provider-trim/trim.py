"""Spike B: trim a copy of openmls_libcrux_crypto (openmls rev be2368a) to
AgentConnect's one ciphersuite, MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519:
every other suite is refused, and the ECDSA (P-256) and ML-DSA code paths and
dependencies are gone. HPKE stays as it is (hpke-rs-libcrux dispatches its
KEMs itself). Run once on the fresh copy: python trim.py
"""

import re
from pathlib import Path

HERE = Path(__file__).parent
SUITE = "Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519"


def cut_block(s: str, start: int) -> str:
    """Remove from `start` through the brace block that follows it (and a trailing newline)."""
    i = s.index("{", start)
    depth = 0
    for j in range(i, len(s)):
        depth += {"{": 1, "}": -1}.get(s[j], 0)
        if depth == 0:
            end = j + 1
            break
    while end < len(s) and s[end] in ",\n":
        end += 1
    line_start = s.rfind("\n", 0, start) + 1
    return s[:line_start] + s[end:]


src = HERE / "src/crypto.rs"
s = src.read_text()

# The sign/verify/keygen arms for ECDSA and ML-DSA.
for pat in (
    r"[ \t]*SignatureScheme::ECDSA_SECP256R1_SHA256 => \{",
    r"[ \t]*#\[cfg\(feature = \"draft-ietf-mls-pq-ciphersuites\"\)\]\n"
    r"[ \t]*SignatureScheme::MLDSA44 \| SignatureScheme::MLDSA65 \| SignatureScheme::MLDSA87"
    r" => \{\n",
):
    while m := re.search(pat, s):
        s = cut_block(s, m.start())

# Only our suite is supported.
s = s.replace(
    "    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {\n",
    "    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {\n"
    f"        if ciphersuite != {SUITE} {{\n"
    "            return Err(CryptoError::UnsupportedCiphersuite);\n        }\n",
)
m = re.search(r"    fn supported_ciphersuites\(&self\) -> Vec<Ciphersuite> \{", s)
s = cut_block(s, m.start())
s = s.replace(
    "    fn hkdf_extract(",
    "    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {\n"
    f"        vec![{SUITE}]\n    }}\n\n    fn hkdf_extract(",
    1,
)

# The ML-DSA glue module and the tests.
for pat in (
    r"#\[cfg\(feature = \"draft-ietf-mls-pq-ciphersuites\"\)\]\nmod ml_dsa \{",
    r"#\[cfg\(test\)\]\nmod tests \{",
):
    while m := re.search(pat, s):
        s = cut_block(s, m.start())
# The ML-DSA module's doc comment, left without its item.
s = re.sub(r"/// ML-DSA \(FIPS 204\) glue over .*?(?=\Z|\n[^/])", "", s, flags=re.S)
src.write_text(s.rstrip() + "\n")

toml = HERE / "Cargo.toml"
t = toml.read_text()
t = t.replace("rust-version.workspace = true\n", "")
t = re.sub(r"libcrux-ecdsa = .*\n", "", t)
t = re.sub(r"libcrux-ml-dsa = .*\n", "", t)
t = t.replace('    "dep:libcrux-ml-dsa",\n', "")
t = t.replace('    "openmls_rust_crypto/draft-ietf-mls-pq-ciphersuites",\n', "")
t = t.replace("openmls_traits = { workspace = true }", 'openmls_traits = { version = "=0.6.0" }')
t = t.replace(
    "openmls_memory_storage = { workspace = true }",
    'openmls_memory_storage = { version = "=0.6.0" }',
)
t = t.replace("tls_codec.workspace = true", 'tls_codec = "0.5"')
t = t[: t.index("[dev-dependencies]")]
toml.write_text(t)

# Upstream notes that do not apply to the copy.
for doc in ("CHANGELOG.md", "README.md"):
    (HERE / doc).unlink(missing_ok=True)
