"""Validate a generated JSON SBOM against CycloneDX's strict 1.6 schema."""

import argparse
import json
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    error = None
    try:
        raw = args.sbom.read_text(encoding="utf-8")
        validation_error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(raw)
        if validation_error is not None:
            # The full error representation embeds the entire schema and input.
            error = str(validation_error).partition("\n")[0][:1000]
    except (OSError, ValueError) as exc:
        error = str(exc)
    result = {
        "sbom": str(args.sbom),
        "schema": "CycloneDX 1.6 JSON (strict)",
        "valid": error is None,
        "errors": [] if error is None else [error],
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
