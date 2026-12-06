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

`just contract` holds a sidecar to the manifest's rules. Every data file has
exactly one entry, in the manifest or here; an entry in both fails, as does a
sidecar without its data file. Only `.json` data files can have a sidecar, and
nothing but sidecars and this README belongs here.
