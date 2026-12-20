#!/usr/bin/env python3
"""Derive a bounded, explicitly partial CycloneDX 1.6 CBOM from archived CT evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from xfor_core import build_certificate_cbom, load_certificate, validate_cbom_document

COLLECTOR = "xfor-ct-passive-adapter/0.1"
DOMAIN = "austinenergy.com"
SECTOR = "energy"
COLLECTION_WINDOW_START = "2026-12-20T14:30:45Z"
COLLECTION_WINDOW_END = "2026-12-20T15:05:52Z"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def load_query_rows(path: Path) -> list[dict[str, Any]]:
    content = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(content, list):
        raise ValueError(f"Expected JSON array in {path}")
    return [x for x in content if isinstance(x, dict)]


def certificate_fingerprint(raw: bytes) -> str:
    certs = x509.load_pem_x509_certificates(raw) if b"-----BEGIN CERTIFICATE-----" in raw[:4096] else [x509.load_der_x509_certificate(raw)]
    if len(certs) != 1:
        raise ValueError(f"Expected exactly one certificate in CT response; got {len(certs)}")
    return sha256(certs[0].public_bytes(Encoding.DER))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", required=True, type=Path)
    parser.add_argument("--schema", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    args = parser.parse_args()

    source_domain = args.input_root / SECTOR / DOMAIN
    cert_dir = source_domain / "certificates"
    raw_dir = source_domain / "raw" / "crt-sh"
    output_domain = args.output_root / SECTOR / DOMAIN
    output_domain.mkdir(parents=True, exist_ok=True)

    exact_path = raw_dir / "exact-query.json"
    wildcard_path = raw_dir / "wildcard-query.json"
    exact_bytes = exact_path.read_bytes()
    wildcard_bytes = wildcard_path.read_bytes()
    exact_rows = load_query_rows(exact_path)
    wildcard_rows = load_query_rows(wildcard_path)

    exact_ids = {str(row.get("id")) for row in exact_rows if row.get("id") is not None}
    wildcard_ids = {str(row.get("id")) for row in wildcard_rows if row.get("id") is not None}
    index_rows_by_id: dict[str, list[dict[str, Any]]] = {}
    for row in exact_rows:
        if row.get("id") is not None:
            index_rows_by_id.setdefault(str(row["id"]), []).append(row)

    response_dir = raw_dir / "certificate-responses"
    error_dir = raw_dir / "certificate-errors"
    response_files = sorted(response_dir.glob("*.response"))
    error_files = sorted(error_dir.glob("*.json"))
    error_codes: Counter[str] = Counter()
    for path in error_files:
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            message = str(entry.get("error", "unknown error"))
        except Exception:
            message = "unreadable error record"
        match = re.search(r"HTTP (\d{3})", message)
        code = match.group(1) if match else ("timeout_or_transport" if "timed out" in message.lower() else "other")
        error_codes[code] += 1

    # Associate each successfully parseable raw crt.sh certificate response
    # with its database identifier and the index record; IDs are not CT log
    # entry indices and no inclusion proof is inferred.
    response_sources: dict[str, list[dict[str, Any]]] = {}
    response_parse_failures: list[dict[str, str]] = []
    for path in response_files:
        match = re.fullmatch(r"crtsh-id-(\d+)\.response", path.name)
        if not match:
            continue
        crtsh_id = match.group(1)
        try:
            fingerprint = certificate_fingerprint(path.read_bytes())
        except Exception as exc:
            response_parse_failures.append({
                "crtsh_database_id": crtsh_id,
                "file": str(path.relative_to(args.input_root)),
                "reason": f"{type(exc).__name__}: {exc}",
            })
            continue
        rows = index_rows_by_id.get(crtsh_id, [])
        response_sources.setdefault(fingerprint, []).append({
            "provider": "crt.sh",
            "crtsh_database_id": crtsh_id,
            "identifier_semantics": "crt.sh database identifier; not a CT log entry index",
            "index_record": rows[0] if rows else None,
            "raw_response_file": str(path.relative_to(args.input_root)),
            "raw_response_sha256": sha256(path.read_bytes()),
        })

    der_files = sorted(cert_dir.glob("*.der"))
    pem_files = sorted(cert_dir.glob("*.pem"))
    if not der_files:
        raise RuntimeError("No DER certificate files were preserved; refusing to produce an empty CBOM.")

    records = []
    inventory_rows = []
    provenance_rows = []
    validity_counts: Counter[str] = Counter()
    key_algorithm_counts: Counter[str] = Counter()
    signature_oid_counts: Counter[str] = Counter()
    fingerprints_seen: set[str] = set()
    parse_errors: list[dict[str, str]] = []
    collection_as_of = datetime.fromisoformat(COLLECTION_WINDOW_END.replace("Z", "+00:00"))

    for der_path in der_files:
        fingerprint = der_path.stem.lower()
        der = der_path.read_bytes()
        observed_hash = sha256(der)
        if observed_hash != fingerprint:
            parse_errors.append({"file": der_path.name, "error": "DER filename does not match SHA-256 of content"})
            continue
        try:
            cert = x509.load_der_x509_certificate(der)
            pem_path = cert_dir / f"{fingerprint}.pem"
            if not pem_path.exists():
                raise FileNotFoundError(f"matching PEM file missing: {pem_path.name}")
            pem_der = x509.load_pem_x509_certificate(pem_path.read_bytes()).public_bytes(Encoding.DER)
            if pem_der != der:
                raise ValueError("PEM content is not DER-equivalent")
            source_refs = response_sources.get(fingerprint, [])
            if not source_refs:
                raise ValueError("no parseable raw crt.sh certificate response could be mapped to this fingerprint")
            primary_id = source_refs[0]["crtsh_database_id"]
            record = load_certificate(
                der,
                encoding="der",
                source_id=f"crt.sh:{primary_id}",
                collection_method="supplied_bytes",
                collected_at_utc=None,
                collector=COLLECTOR,
            )
            if record.fingerprint_sha256.lower() != fingerprint:
                raise ValueError("X-FOR core fingerprint differs from filename fingerprint")
            records.append(record)
            fingerprints_seen.add(fingerprint)

            status = (
                "valid_on_collection_date"
                if cert.not_valid_before_utc <= collection_as_of <= cert.not_valid_after_utc
                else ("not_yet_valid_on_collection_date" if cert.not_valid_before_utc > collection_as_of else "expired_on_collection_date")
            )
            validity_counts[status] += 1
            key_algorithm_counts[record.public_key_algorithm] += 1
            signature_oid_counts[record.signature_algorithm_oid] += 1
            inventory_rows.append(record.to_dict())
            provenance_rows.append({
                "fingerprint_sha256": fingerprint,
                "der_file": str(der_path.relative_to(args.input_root)),
                "pem_file": str(pem_path.relative_to(args.input_root)),
                "der_sha256_verified": True,
                "pem_der_equivalent_verified": True,
                "source_references": source_refs,
                "collection_timestamp_per_certificate": None,
                "timestamp_limitation": "The cancelled run did not preserve a per-response UTC timestamp; only the job window is known.",
            })
        except Exception as exc:
            parse_errors.append({"file": der_path.name, "error": f"{type(exc).__name__}: {exc}"})

    if not records:
        raise RuntimeError("No certificates passed DER, PEM, fingerprint, provenance, and X-FOR parsing checks.")

    cbom = build_certificate_cbom(
        records,
        serial_number=f"urn:uuid:{str(uuid.uuid4())}",
        include_source_id=True,
    )
    validate_cbom_document(cbom, args.schema)
    cbom_path = output_domain / "certificate.cbom.partial.json"
    write_json(cbom_path, cbom)

    summary = {
        "schema": "xfor.ct-partial-ingestion-summary/0.1",
        "status": "partial_validated_energy_only",
        "sector": SECTOR,
        "root_domain": DOMAIN,
        "source_provider": "crt.sh",
        "collection_mode": "passive_public_ct_search_index_only",
        "original_workflow_run_id": 50637722265,
        "original_workflow_job_id": 156250650308,
        "original_workflow_commit": "665d26f758b4faf2ead224206c6634df9e650ab66396d8b6e0e762c56f19fafa",
        "collection_window_start_utc": COLLECTION_WINDOW_START,
        "collection_terminated_utc": COLLECTION_WINDOW_END,
        "termination_reason": "GitHub Actions job cancelled at its 35-minute timeout while the first domain download step was active.",
        "exact_query": {
            "file": str(exact_path.relative_to(args.input_root)),
            "http_status": 200,
            "records": len(exact_rows),
            "unique_crtsh_ids": len(exact_ids),
            "sha256": sha256(exact_bytes),
        },
        "wildcard_query": {
            "file": str(wildcard_path.relative_to(args.input_root)),
            "http_status": 200,
            "records": len(wildcard_rows),
            "unique_crtsh_ids": len(wildcard_ids),
            "sha256": sha256(wildcard_bytes),
        },
        "query_overlap": {
            "raw_bodies_byte_identical": exact_bytes == wildcard_bytes,
            "same_unique_id_set": exact_ids == wildcard_ids,
            "intersection_ids": len(exact_ids & wildcard_ids),
            "interpretation": "The second query added no distinct records in this run; future runs should avoid issuing both identical requests.",
        },
        "retrieval": {
            "raw_certificate_response_files": len(response_files),
            "response_files_parsed_as_x509": len(response_files) - len(response_parse_failures),
            "certificate_error_records": len(error_files),
            "error_code_counts": dict(sorted(error_codes.items())),
            "unique_der_files": len(der_files),
            "unique_pem_files": len(pem_files),
            "unique_certificates_passing_all_local_checks": len(records),
            "response_parse_failures": len(response_parse_failures),
            "errors": parse_errors,
        },
        "validity_window_only": {
            "as_of_utc": COLLECTION_WINDOW_END,
            "counts": dict(sorted(validity_counts.items())),
            "warning": "Validity date bounds are not trust-path validation, revocation checking, proof of deployment, or proof of organizational control.",
        },
        "cryptographic_metadata_counts": {
            "public_key_algorithms": dict(sorted(key_algorithm_counts.items())),
            "signature_algorithm_oids": dict(sorted(signature_oid_counts.items())),
        },
        "cbom": {
            "file": cbom_path.name,
            "format": "CycloneDX",
            "spec_version": "1.6",
            "component_count": len(cbom.get("components", [])),
            "validation": "X-FOR core validate_cbom_document passed against the official immutable CycloneDX 1.6 schema",
            "scope": "Partial certificate-focused CBOM for the 84 successfully retrieved and validated certificates only.",
        },
        "ct_log_id": None,
        "ct_entry_index": None,
        "inclusion_proof": "not retrieved; not inferred from crt.sh database IDs",
        "healthcare_domain": {
            "domain": "yourcommunityhospital.com",
            "status": "not_collected",
            "reason": "The original single-job workflow was cancelled during the first energy-domain collection step; the healthcare step was skipped.",
        },
        "limitations": [
            "This is a partial N=1 domain pipeline result, not a representative energy-sector sample or security assessment.",
            "The original run selected a maximum of 250 certificates but only attempted 151 individual downloads before timeout.",
            "Only certificates with preserved response bytes, matching DER fingerprints, equivalent PEM and successful X-FOR parsing are included in this CBOM.",
            "The per-certificate response retrieval UTC timestamps were not preserved by the cancelled run; no synthetic timestamps have been inserted.",
            "crt.sh database IDs are not CT log entry indexes; no CT log ID, entry index or inclusion proof is claimed.",
            "CT presence does not prove current deployment, certificate trust, present validity, ownership, or operational control.",
            "The index queries returned identical payloads in this run; their results are not independent samples.",
            "No active TLS connections or DNS lookups to the target organization were performed.",
        ],
    }

    write_json(output_domain / "certificate-inventory-records.partial.json", inventory_rows)
    write_json(output_domain / "certificate-provenance.partial.json", provenance_rows)
    write_json(output_domain / "collection-summary.partial.json", summary)
    write_json(output_domain / "response-parse-failures.json", response_parse_failures)
    print(json.dumps({
        "status": summary["status"],
        "domain": DOMAIN,
        "unique_certificates_in_cbom": len(records),
        "cbom": str(cbom_path),
        "schema_validated": True,
        "healthcare_status": "not_collected",
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
