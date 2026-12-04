"""Validate hndlscan SARIF output.

Checks each file against the official SARIF 2.1.0 JSON schema and against
GitHub code scanning's extra requirement that every result has a physical
artifact location (otherwise the whole upload is rejected).

Usage: python scripts/validate_sarif.py SCHEMA.json FILE.sarif [FILE.sarif ...]
Requires: pip install jsonschema
"""

import json
import sys

from jsonschema import Draft7Validator


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f:
        validator = Draft7Validator(json.load(f))
    failed = False
    for path in sys.argv[2:]:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        errors = list(validator.iter_errors(doc))
        results = [r for run in doc.get("runs", []) for r in run.get("results", [])]
        missing = [
            r.get("ruleId")
            for r in results
            if not r.get("locations")
            or not r["locations"][0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
        ]
        print(f"{path}: {len(results)} results, {len(errors)} schema errors, {len(missing)} without artifact location")
        for e in errors[:20]:
            print(f"  schema: {list(e.path)}: {e.message[:200]}")
        for m in missing[:20]:
            print(f"  github: result {m} has no physicalLocation.artifactLocation.uri")
        failed = failed or bool(errors) or bool(missing)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
