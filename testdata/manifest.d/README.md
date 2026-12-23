# Manifest sidecars

An entry of [`../MANIFEST.json`](../MANIFEST.json) in a file of its own, so
that two changes that each add a data file don't edit the same lines. A new
file in `testdata/` takes a sidecar here; the entries already in the manifest
stay there.

The sidecar's path under this directory is the data file's path under
`testdata/` (`manifest.d/runtime-example.json` describes
`testdata/runtime-example.json`), and its content is the entry's object:

```json
{
  "description": "What the file holds and which tests write and read it.",
  "suites": ["rust", "python"]
}
```

A file a script writes also says which, `"generated_by": [script]` or
`[script, its sections]`, with a script `scripts/check_manifest.py` lists. The script's list of
the files it writes (`scripts/runtime_vector_names.py`) must have the file, and the Python reference is then a test that
mentions the script.

A runtime vector file that its Rust test writes says `"written_by"` with that
test's path instead, and one that nothing writes any more says `"frozen"` with its
SHA-256 ([TESTING.md](../../TESTING.md)). An entry has at most one of the three.

`just contract` holds a sidecar to the manifest's rules. Every data file has
exactly one entry, in the manifest or here; an entry in both fails, as does a
sidecar without its data file. Only `.json` data files can have a sidecar, and
nothing but sidecars and this README belongs here.
