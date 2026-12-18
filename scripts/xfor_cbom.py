#!/usr/bin/env python3
"""X-FOR CBOM metadata-only import/export CLI."""
import argparse, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))
from xfor_qsiem.cbom_interop import export_xfor_inventory_to_cbom, import_cbom_to_xfor_inventory


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    ex = sub.add_parser("export"); ex.add_argument("input", type=Path); ex.add_argument("output", type=Path)
    ex.add_argument("--component-name", required=True); ex.add_argument("--component-version", default="unspecified")
    im = sub.add_parser("import"); im.add_argument("input", type=Path); im.add_argument("output", type=Path)
    a = p.parse_args(); payload = json.loads(a.input.read_text(encoding="utf-8"))
    if a.command == "export":
        records = payload.get("assets") if isinstance(payload, dict) else payload
        if not isinstance(records, list): p.error("input must be an array or object with assets array")
        result = export_xfor_inventory_to_cbom(records, component_name=a.component_name, component_version=a.component_version)
    else: result = import_cbom_to_xfor_inventory(payload)
    a.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {a.output}: {len(result.get('components', [])) if isinstance(result, dict) else len(result)} records")


if __name__ == "__main__": main()
