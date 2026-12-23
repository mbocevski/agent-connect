#!/bin/sh
# The commit hook's type check. It installs what ty needs without building the
# binding, a release build of minutes after any change to the Rust sources: the
# binding is typed by its stub, which ty reads from this checkout (extra-paths in
# pyproject.toml). --inexact leaves an installed binding in place.
set -eu
uv sync --all-packages --frozen --inexact --no-install-package agentconnect-core
exec uv run --no-sync ty check
