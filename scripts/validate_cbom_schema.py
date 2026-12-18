#!/usr/bin/env python3
"""Validate CBOM JSON against pinned official CycloneDX schemas."""
import argparse, json, sys
from pathlib import Path


def load(path):
    try: return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc: raise SystemExit(f"Cannot read {path}: {exc}") from exc


def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument("input", type=Path)
    p.add_argument("--schema", required=True, type=Path); p.add_argument("--cryptography-defs", type=Path)
    p.add_argument("--jsf-schema", type=Path); a = p.parse_args()
    try:
        from jsonschema import Draft7Validator, FormatChecker
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT7
    except ImportError as exc: raise SystemExit("Install jsonschema>=4.22,<5") from exc
    schema, doc = load(a.schema), load(a.input); Draft7Validator.check_schema(schema)
    registry = Registry()
    for uri, path in [
        ("http://cyclonedx.org/schema/cryptography-defs.schema.json", a.cryptography_defs),
        ("http://cyclonedx.org/schema/jsf-0.82.schema.json", a.jsf_schema),
    ]:
        if path: registry = registry.with_resource(uri, Resource.from_contents(load(path), default_specification=DRAFT7))
    validator = Draft7Validator(schema, registry=registry, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    if errors:
        for e in errors:
            where = ".".join(map(str, e.absolute_path)) or "<root>"
            print(f"INVALID {where}: {e.message}", file=sys.stderr)
        return 1
    print(f"VALID: {a.input} conforms to the supplied official schema"); return 0


if __name__ == "__main__": raise SystemExit(main())
