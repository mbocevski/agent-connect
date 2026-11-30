"""Spike B: summarize run.py's JSON for web/storage.html (stdin)."""

import json
import sys

d = json.load(sys.stdin)
for b, r in d.items():
    print("==", b, r.get("browser_version", ""), r.get("launch_error", ""), r.get("error", ""))
    for k, v in r.items():
        if not isinstance(v, dict):
            continue
        if "error" in v:
            print(k, "ERROR", v["error"][:500])
            continue
        if k.startswith("schema"):
            print(
                k,
                v["cipher"],
                "plaintextFound =",
                v["plaintextFound"],
                "files",
                [(f["size"], f["marker"], f["tableName"], f["sqliteHeader"]) for f in v["files"]],
            )
            for db in ("daemon", "mls"):
                x = v[db]
                print(
                    "  ",
                    db,
                    "objects",
                    x["objects"],
                    "reopened",
                    x["objectsAfterReopen"],
                    "openMs",
                    round(x["openMs"]),
                    "schemaMs",
                    round(x["schemaMs"]),
                    "sqlite",
                    x["sqlite"],
                    "cipher",
                    x["cipherInfo"],
                    "|",
                    x["wrongKey"],
                )
        if k.startswith("crash"):
            det, rnd = v["deterministic"], v["random"]
            print(k, "deterministic", det["runs"], "failed", len(det["failed"]), det["failed"][:2])
            print(
                "   steps",
                [
                    (p["step"], p["expected"], p["n"], p["ok"], p["attempts"], p["reopenMs"])
                    for p in det["points"][:7]
                ],
            )
            print(
                "   random",
                rnd["runs"],
                "failed",
                len(rnd["failed"]),
                rnd["failed"][:2],
                "committed",
                rnd["transactionsCommitted"],
                "maxAttempts",
                rnd["maxReopenAttempts"],
                "reopenMs",
                rnd["reopenMs"],
            )
        if k == "estimate":
            print("estimate", v)
    print("persisted", r.get("persisted"))
