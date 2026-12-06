# Runtime vector sections

A vector file written by `scripts/gen_runtime_vectors.py` has a module of its own
here, so that changes that each add a file don't edit the same lines of the
generator or of the test that checks it. The generator finds the modules by glob,
in the order of their names, and skips a name that starts with `_`.

A module has two names:

- `FILE`, the vector file's name in `testdata/`, always `runtime-<name>.json`, a string
  written out (`scripts/runtime_vector_names.py` reads it without running the module);
- `vectors(gen)`, which is given the generator module (`gen.SEED`, `gen.START`,
  `gen.GROUP` and its helpers) and answers what the file holds: a dict, in the
  generator's layout (a list is written one case per line).

```python
"""Vectors of the runtime-example.json file: what ... answers."""

import random

FILE = "runtime-example.json"


def vectors(gen):
    rng = random.Random(gen.SEED + 100)  # a number no other section uses
    return {"about": "...", "cases": [...]}
```

A new file also takes a sidecar in `testdata/manifest.d/` ([its README](../../testdata/manifest.d/README.md)),
with `"generated_by": ["scripts/gen_runtime_vectors.py", "scripts/runtime_vector_sections"]`.
`daemon/tests/test_runtime_vectors.py` fails unless the files the generator writes are
exactly the files whose entries say so.
Run `uv run --all-packages python scripts/gen_runtime_vectors.py` to write it;
`--check` and `daemon/tests/test_runtime_vectors.py` fail while it is stale. The
sections written before this directory are still in the generator.
