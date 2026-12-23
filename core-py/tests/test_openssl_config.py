"""The core's own OpenSSL and Python's are two in one process. What an OpenSSL
config file names is never code the core's loads, and Python's own reads the
file as it would without the core.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

MODULE = """
#include <stdio.h>
#include <stdlib.h>
__attribute__((constructor)) static void loaded(void) {
    const char *p = getenv("AC_TEST_MODULE_LOADED");
    FILE *f = p ? fopen(p, "w") : NULL;
    if (f) fclose(f);
}
"""

# A module to load, and a setting Python's `ssl` shows it read.
CONFIG = """
openssl_conf = init
[init]
providers = provs
ssl_conf = tls
[provs]
default = base
named = module
[base]
activate = 1
[module]
module = {module}
activate = 1
[tls]
system_default = one
[one]
Ciphersuites = TLS_AES_128_GCM_SHA256
"""

OPEN = """
import random, sys
import agentconnect_core as ac
rng = random.Random(7)
instance = ac.Identity._generate_for_testing(1)._create_instance_for_testing(seed=2)
ac.Client._seeded_for_testing(sys.argv[1], instance.to_secret_bytes(), 3, rng.randbytes(32))
"""

PYTHONS = """
import ssl
ciphers = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).get_ciphers()
print(*(c["name"] for c in ciphers if c["name"].startswith("TLS_")))
"""


@pytest.fixture
def config(tmp_path: Path) -> Path:
    (tmp_path / "module.c").write_text(MODULE)
    module = tmp_path / "named.so"
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-o", module, tmp_path / "module.c"], check=True, timeout=60
    )
    path = tmp_path / "openssl.cnf"
    path.write_text(CONFIG.format(module=module))
    return path


def child(config: Path | None, tmp_path: Path, name: str, code: str) -> tuple[str, bool]:
    """What `code` prints in a Python of its own, and whether the config's
    module was loaded there."""
    loaded = tmp_path / f"{name}.loaded"
    env = os.environ | {"AC_TEST_MODULE_LOADED": str(loaded)}
    env.pop("OPENSSL_CONF", None)
    if config is not None:
        env["OPENSSL_CONF"] = str(config)
    done = subprocess.run(
        [sys.executable, "-c", code, tmp_path / f"{name}.sqlite3"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip(), loaded.exists()


def test_the_core_loads_no_module_a_config_names(config: Path, tmp_path: Path) -> None:
    assert child(config, tmp_path, "core", OPEN) == ("", False)


def test_pythons_own_openssl_reads_its_config_as_without_the_core(
    config: Path, tmp_path: Path
) -> None:
    alone = child(config, tmp_path, "alone", PYTHONS)
    assert alone[0] == "TLS_AES_128_GCM_SHA256"
    assert child(None, tmp_path, "unset", PYTHONS)[0] != alone[0], "the config says it"
    assert child(config, tmp_path, "after", OPEN + PYTHONS) == alone
