#!/usr/bin/env python3
"""Passive CT index ingestion for the two X-FOR functional pilot domains.

This collector queries public CT search indexes only. It does not perform DNS
resolution, TLS connections, port scans, or service discovery. CT index record
IDs are not CT log entry indexes and are never represented as such.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from xfor_core import build_certificate_cbom, load_certificate, validate_cbom_document

USER_AGENT = "X-FOR-CT-Passive-Pilot/0.1 (public research; no active endpoint connections)"
CT_POISON_OID = "1.3.6.1.4.1.11129.2.4.3"
SCT_LIST_OID = "1.3.6.1.4.1.11129.2.4.2"
ALLOWED_PILOTS = {
    ("energy", "austinenergy.com"),
    ("healthcare", "yourcommunityhospital.com"),
}
MAX_CERTIFICATES = 25
MAX_CERTSPOTTER_PAGES = 3
EARLY_FALLBACK_AFTER_CONSECUTIVE_FAILURES = 4
REQUEST_TIMEOUT_SECONDS = 30
RETRY_COUNT = 2
REQUEST_DELAY_SECONDS = 1.2
XFOR_COLLECTOR = "xfor-ct-passive-adapter/0.1"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def safe_component(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value)[:120]


def http_get(url: str, *, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    last_error: Exception | None = None
    for attempt in range(RETRY_COUNT + 1):
        try:
            request = urllib.request.Request(url, headers=request_headers, method="GET")
            with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                return response.status, response.read(), {k.lower(): v for k, v in response.headers.items()}
        except urllib.error.HTTPError as exc:
            body = exc.read()
            return exc.code, body, {k.lower(): v for k, v in exc.headers.items()}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt < RETRY_COUNT:
                time.sleep(2 ** attempt)
    raise RuntimeError(f"HTTP request failed after retries: {url}: {last_error}")


def record_http_error(errors: list[dict[str, str]], source: str, url: str, exc: Exception) -> None:
    errors.append({
        "source": source,
        "url": url,
        "observed_at_utc": utc_now(),
        "error_type": type(exc).__name__,
        "error": str(exc)[:1000],
    })


def normalize_names(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        values = raw.splitlines()
    elif isinstance(raw, list):
        values = [str(x) for x in raw]
    else:
        values = [str(raw)]
    return sorted({x.strip().lower().rstrip(".") for x in values if x and x.strip()})


def matches_domain(names: list[str], domain: str) -> bool:
    for name in names:
        normalized = name.removeprefix("*.").lower().rstrip(".")
        if normalized == domain or normalized.endswith("." + domain):
            return True
    return False


def cert_type_from_x509(cert: x509.Certificate) -> str:
    try:
        cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(CT_POISON_OID))
        return "precertificate"
    except x509.ExtensionNotFound:
        pass
    try:
        cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(SCT_LIST_OID))
        return "certificate_with_embedded_sct_extension"
    except x509.ExtensionNotFound:
        return "certificate_or_precertificate_unresolved"


def parse_and_store_certificate(
    raw_certificate: bytes,
    *,
    encoding: str,
    domain_dir: Path,
    source_id: str,
    source_reference: dict[str, Any],
    dns_names: list[str],
    discovered_at: str | None,
    declared_cert_type: str | None,
    collected_at_utc: str,
) -> tuple[str, dict[str, Any]]:
    if encoding == "pem":
        parsed = x509.load_pem_x509_certificates(raw_certificate)
    else:
        parsed = [x509.load_der_x509_certificate(raw_certificate)]
    if not parsed:
        raise ValueError("provider response did not contain a parseable X.509 certificate")

    stored: list[dict[str, Any]] = []
    for index, cert in enumerate(parsed):
        der = cert.public_bytes(Encoding.DER)
        pem = cert.public_bytes(Encoding.PEM)
        fingerprint = sha256_hex(der)
        record_id = source_id if len(parsed) == 1 else f"{source_id}:bundle-{index + 1}"
        inventory = load_certificate(
            der,
            encoding="der",
            source_id=record_id,
            collection_method="supplied_bytes",
            collected_at_utc=collected_at_utc,
            collector=XFOR_COLLECTOR,
        )

        certificates_dir = domain_dir / "certificates"
        certificates_dir.mkdir(parents=True, exist_ok=True)
        der_path = certificates_dir / f"{fingerprint}.der"
        pem_path = certificates_dir / f"{fingerprint}.pem"
        if not der_path.exists():
            der_path.write_bytes(der)
        if not pem_path.exists():
            pem_path.write_bytes(pem)

        actual_type = cert_type_from_x509(cert)
        resolved_type = declared_cert_type if declared_cert_type in {"cert", "precert", "certificate", "precertificate"} else actual_type
        inventory_record = inventory.to_dict()
        stored.append({
            "fingerprint_sha256": fingerprint,
            "source_id": record_id,
            "certificate_type": resolved_type,
            "certificate_type_basis": (
                "Cert Spotter issuance.cert.type" if declared_cert_type in {"cert", "precert"}
                else "X.509 CT poison/SCT extension inspection; unresolved where not determinable"
            ),
            "der_path": str(der_path.relative_to(domain_dir)),
            "pem_path": str(pem_path.relative_to(domain_dir)),
            "der_size_bytes": len(der),
            "pem_size_bytes": len(pem),
            "dns_names_from_index": dns_names,
            "discovered_at_utc_from_index": discovered_at,
            "source_reference": source_reference,
            "xfor_inventory_record": inventory_record,
        })
    return stored[0]["fingerprint_sha256"], {"records": stored}


def collect_crtsh(domain: str, domain_dir: Path, collected_at_utc: str, errors: list[dict[str, str]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_dir = domain_dir / "raw" / "crt-sh"
    raw_dir.mkdir(parents=True, exist_ok=True)
    # A single root-domain query is used; the prior exact and wildcard
    # queries returned byte-identical 574-row payloads in the pilot.
    query_sets = [("exact", domain)]
    rows_by_id: dict[str, dict[str, Any]] = {}
    query_results: list[dict[str, Any]] = []
    query_failed = False

    for label, query in query_sets:
        url = "https://crt.sh/?" + urllib.parse.urlencode({"q": query, "output": "json"})
        response_path = raw_dir / f"{label}-query.json"
        try:
            status, body, response_headers = http_get(url, headers={"Accept": "application/json"})
            response_path.write_bytes(body)
            response_meta = {
                "query_label": label,
                "query_value": query,
                "request_url": url,
                "retrieved_at_utc": utc_now(),
                "http_status": status,
                "raw_response_path": str(response_path.relative_to(domain_dir)),
                "raw_response_sha256": sha256_hex(body),
                "response_content_type": response_headers.get("content-type"),
                "response_bytes": len(body),
            }
            if status != 200:
                query_failed = True
                response_meta["status"] = "http_error"
                errors.append({"source": "crt.sh", "url": url, "observed_at_utc": utc_now(), "error": f"HTTP {status}"})
            else:
                parsed = json.loads(body.decode("utf-8-sig"))
                if not isinstance(parsed, list):
                    raise ValueError("crt.sh JSON response was not an array")
                response_meta["records_returned"] = len(parsed)
                response_meta["status"] = "ok"
                for row in parsed:
                    if not isinstance(row, dict):
                        continue
                    cert_id = str(row.get("id", "")).strip()
                    names = normalize_names(row.get("name_value") or row.get("common_name"))
                    if cert_id and matches_domain(names, domain):
                        rows_by_id[cert_id] = row
            query_results.append(response_meta)
        except Exception as exc:
            query_failed = True
            record_http_error(errors, "crt.sh", url, exc)
            query_results.append({
                "query_label": label,
                "query_value": query,
                "request_url": url,
                "retrieved_at_utc": utc_now(),
                "status": "error",
                "error": str(exc)[:1000],
            })
        time.sleep(REQUEST_DELAY_SECONDS)

    certificates: list[dict[str, Any]] = []
    download_failures = 0
    consecutive_download_failures = 0
    stopped_early_after_consecutive_failures = False
    download_attempts = 0
    selected = list(rows_by_id.values())[:MAX_CERTIFICATES]
    truncated = len(rows_by_id) > len(selected)

    for number, row in enumerate(selected, start=1):
        download_attempts += 1
        cert_id = str(row["id"])
        url = f"https://crt.sh/?d={urllib.parse.quote(cert_id, safe='')}"
        names = normalize_names(row.get("name_value") or row.get("common_name"))
        response_path = raw_dir / "certificate-responses" / f"crtsh-id-{safe_component(cert_id)}.response"
        try:
            if number > 1:
                time.sleep(REQUEST_DELAY_SECONDS)
            status, body, response_headers = http_get(url)
            response_path.parent.mkdir(parents=True, exist_ok=True)
            response_path.write_bytes(body)
            if status != 200:
                raise RuntimeError(f"crt.sh certificate download returned HTTP {status}")
            leading = body.lstrip()
            encoding = "pem" if b"-----BEGIN CERTIFICATE-----" in leading[:4096] else "der"
            source_ref = {
                "provider": "crt.sh",
                "crtsh_certificate_id": cert_id,
                "index_record_id": cert_id,
                "index_record_id_semantics": "crt.sh database identifier; not a CT log entry index",
                "request_url": url,
                "index_metadata": row,
                "ct_log_id": None,
                "ct_entry_index": None,
                "inclusion_proof": "not_provided_by_crt.sh_search_response",
                "retrieved_at_utc": utc_now(),
                "raw_certificate_response_path": str(response_path.relative_to(domain_dir)),
                "raw_certificate_response_sha256": sha256_hex(body),
                "response_content_type": response_headers.get("content-type"),
            }
            _, result = parse_and_store_certificate(
                body, encoding=encoding, domain_dir=domain_dir,
                source_id=f"crt.sh:{cert_id}", source_reference=source_ref,
                dns_names=names, discovered_at=None, declared_cert_type=None,
                collected_at_utc=collected_at_utc,
            )
            certificates.extend(result["records"])
            consecutive_download_failures = 0
        except Exception as exc:
            download_failures += 1
            consecutive_download_failures += 1
            record_http_error(errors, "crt.sh-certificate", url, exc)
            error_path = raw_dir / "certificate-errors" / f"crtsh-id-{safe_component(cert_id)}.json"
            write_json(error_path, {"url": url, "observed_at_utc": utc_now(), "error": str(exc)[:1000]})
            if consecutive_download_failures >= EARLY_FALLBACK_AFTER_CONSECUTIVE_FAILURES:
                stopped_early_after_consecutive_failures = True
                print(json.dumps({
                    "provider": "crt.sh",
                    "event": "early_fallback_triggered",
                    "consecutive_failures": consecutive_download_failures,
                    "downloads_attempted": download_attempts,
                }), flush=True)
                break
        if download_attempts % 5 == 0:
            print(json.dumps({
                "provider": "crt.sh",
                "event": "download_progress",
                "downloads_attempted": download_attempts,
                "download_failures": download_failures,
                "parseable_certificates": len(certificates),
            }), flush=True)

    summary = {
        "provider": "crt.sh",
        "query_results": query_results,
        "matched_index_records": len(rows_by_id),
        "certificate_download_attempts": download_attempts,
        "download_failures": download_failures,
        "sample_truncated_at_max_certificates": truncated,
        "stopped_early_after_consecutive_failures": stopped_early_after_consecutive_failures,
        "consecutive_failure_threshold": EARLY_FALLBACK_AFTER_CONSECUTIVE_FAILURES,
        "max_certificates": MAX_CERTIFICATES,
        "status": "partial_or_success" if certificates else ("query_failed" if query_failed else "no_parseable_certificates"),
    }
    return certificates, summary


def collect_certspotter(domain: str, domain_dir: Path, collected_at_utc: str, errors: list[dict[str, str]], *, max_certificates: int = MAX_CERTIFICATES) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_dir = domain_dir / "raw" / "cert-spotter"
    raw_dir.mkdir(parents=True, exist_ok=True)
    all_records: list[dict[str, Any]] = []
    page_summaries: list[dict[str, Any]] = []
    after: str | None = None
    seen_after: set[str] = set()
    total_issuances = 0
    truncated = False

    for page_number in range(1, MAX_CERTSPOTTER_PAGES + 1):
        params: list[tuple[str, str]] = [
            ("domain", domain),
            ("include_subdomains", "true"),
            ("match_wildcards", "true"),
            ("expand", "dns_names"),
            ("expand", "cert_der"),
            ("expand", "cert"),
            ("expand", "discovered_at"),
            ("expand", "issuer"),
        ]
        if after:
            params.append(("after", after))
        url = "https://api.certspotter.com/v1/issuances?" + urllib.parse.urlencode(params)
        raw_path = raw_dir / f"issuances-page-{page_number:02d}.json"
        try:
            status, body, response_headers = http_get(url, headers={"Accept": "application/json"})
            raw_path.write_bytes(body)
            if status != 200:
                raise RuntimeError(f"Cert Spotter returned HTTP {status}")
            payload = json.loads(body.decode("utf-8-sig"))
            if not isinstance(payload, list):
                raise ValueError("Cert Spotter response was not a JSON array")
            page_summaries.append({
                "page": page_number,
                "request_url": url,
                "retrieved_at_utc": utc_now(),
                "http_status": status,
                "raw_response_path": str(raw_path.relative_to(domain_dir)),
                "raw_response_sha256": sha256_hex(body),
                "raw_response_bytes": len(body),
                "records_returned": len(payload),
                "status": "ok",
                "response_date_header": response_headers.get("date"),
            })
            if not payload:
                break
            total_issuances += len(payload)
            for issuance in payload:
                if len(all_records) >= max_certificates:
                    truncated = True
                    break
                if not isinstance(issuance, dict):
                    continue
                names = normalize_names(issuance.get("dns_names"))
                if not names:
                    names = []
                if names and not matches_domain(names, domain):
                    continue
                cert_der_b64 = issuance.get("cert_der")
                cert_sha_provider = (issuance.get("cert_sha256") or "").lower()
                if not cert_der_b64:
                    errors.append({
                        "source": "Cert Spotter",
                        "url": url,
                        "observed_at_utc": utc_now(),
                        "error": f"issuance {issuance.get('id')} returned null cert_der; no local cert bytes available",
                    })
                    continue
                try:
                    der = base64.b64decode(cert_der_b64, validate=True)
                    actual_sha = sha256_hex(der)
                    if cert_sha_provider and actual_sha != cert_sha_provider:
                        raise ValueError(f"cert_sha256 mismatch: provider={cert_sha_provider}, local={actual_sha}")
                    issuance_id = str(issuance.get("id", "unknown"))
                    declared_type = None
                    cert_metadata = issuance.get("cert")
                    if isinstance(cert_metadata, dict):
                        declared_type = cert_metadata.get("type")
                    source_ref = {
                        "provider": "Cert Spotter",
                        "issuance_id": issuance_id,
                        "index_record_id_semantics": "SSLMate issuance object ID; not a CT log entry index",
                        "request_url": url,
                        "provider_cert_sha256": cert_sha_provider or None,
                        "dns_names": names,
                        "issuer": issuance.get("issuer"),
                        "not_before": issuance.get("not_before"),
                        "not_after": issuance.get("not_after"),
                        "discovered_at": issuance.get("discovered_at"),
                        "declared_cert_type": declared_type,
                        "ct_log_id": None,
                        "ct_entry_index": None,
                        "inclusion_proof": "not_provided_by_cert_spotter_issuance_search_api",
                        "raw_page_path": str(raw_path.relative_to(domain_dir)),
                        "raw_page_sha256": sha256_hex(body),
                    }
                    _, result = parse_and_store_certificate(
                        der, encoding="der", domain_dir=domain_dir,
                        source_id=f"certspotter:{issuance_id}", source_reference=source_ref,
                        dns_names=names, discovered_at=issuance.get("discovered_at"),
                        declared_cert_type=declared_type, collected_at_utc=collected_at_utc,
                    )
                    all_records.extend(result["records"])
                except Exception as exc:
                    errors.append({
                        "source": "Cert Spotter certificate",
                        "url": url,
                        "observed_at_utc": utc_now(),
                        "error": f"issuance {issuance.get('id')}: {str(exc)[:1000]}",
                    })

            if len(all_records) >= max_certificates:
                truncated = True
                break
            next_after = str(payload[-1].get("id", "")) if isinstance(payload[-1], dict) else ""
            if not next_after or next_after in seen_after:
                break
            seen_after.add(next_after)
            after = next_after
            time.sleep(REQUEST_DELAY_SECONDS)
        except Exception as exc:
            record_http_error(errors, "Cert Spotter", url, exc)
            page_summaries.append({
                "page": page_number,
                "request_url": url,
                "retrieved_at_utc": utc_now(),
                "status": "error",
                "error": str(exc)[:1000],
            })
            break
    else:
        truncated = True

    summary = {
        "provider": "Cert Spotter APIv1",
        "api_semantics": "returns unexpired issuances; issuance objects may coalesce certificate and precertificate CT entries",
        "pages": page_summaries,
        "issuances_seen": total_issuances,
        "certificate_records_parsed": len(all_records),
        "max_certificates": max_certificates,
        "max_pages": MAX_CERTSPOTTER_PAGES,
        "page_limit_reached": truncated,
        "status": "partial_or_success" if all_records else "no_parseable_certificates",
    }
    return all_records, summary


def write_manifests(domain_dir: Path) -> None:
    lines: list[str] = []
    for path in sorted(p for p in domain_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS.txt"):
        relative = path.relative_to(domain_dir).as_posix()
        lines.append(f"{sha256_hex(path.read_bytes())}  {relative}")
    (domain_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run(domain: str, sector: str, output: Path, schema: Path) -> int:
    if (sector, domain) not in ALLOWED_PILOTS:
        raise SystemExit(f"Refusing domain outside the fixed pilot allowlist: {sector}:{domain}")
    if not schema.is_file():
        raise SystemExit(f"CycloneDX 1.6 schema file does not exist: {schema}")

    collected_at = utc_now()
    domain_dir = output / sector / domain
    domain_dir.mkdir(parents=True, exist_ok=True)
    errors: list[dict[str, str]] = []

    crt_records, crt_summary = collect_crtsh(domain, domain_dir, collected_at, errors)
    records = list(crt_records)
    cert_summary: dict[str, Any] | None = None

    # Use Cert Spotter when crt.sh was unreachable or could not provide usable
    # certificate bytes. If crt.sh yielded a partial set, Cert Spotter fills
    # gaps; SHA-256 deduplication happens before building the CBOM.
    if crt_summary["status"] != "partial_or_success" or crt_summary["download_failures"] > 0:
        already_unique = {item["fingerprint_sha256"] for item in records}
        remaining_sample = max(0, MAX_CERTIFICATES - len(already_unique))
        if remaining_sample:
            spotter_records, cert_summary = collect_certspotter(
                domain, domain_dir, collected_at, errors,
                max_certificates=remaining_sample,
            )
            records.extend(spotter_records)
        else:
            cert_summary = {
                "provider": "Cert Spotter APIv1",
                "status": "not_queried_sample_limit_reached",
                "max_certificates": MAX_CERTIFICATES,
            }

    deduplicated: dict[str, dict[str, Any]] = {}
    for item in records:
        fp = item["fingerprint_sha256"]
        if fp not in deduplicated:
            deduplicated[fp] = item
        else:
            prior = deduplicated[fp]
            prior_refs = prior.setdefault("additional_source_references", [])
            prior_refs.append({
                "source_id": item["source_id"],
                "source_reference": item["source_reference"],
            })

    inventory_records = [item["xfor_inventory_record"] for item in deduplicated.values()]
    cbom_status = "not_generated_no_validated_certificate_bytes"
    cbom_path: str | None = None
    cbom_validation: str | None = None
    if inventory_records:
        # Rebuild typed X-FOR records from the original DER files to keep the
        # adapter boundary narrow and all component semantics in xfor_core.
        from xfor_core import load_certificate as xfor_load_certificate
        typed_records = []
        for fp, item in sorted(deduplicated.items()):
            der_path = domain_dir / item["der_path"]
            typed_records.append(xfor_load_certificate(
                der_path.read_bytes(),
                encoding="der",
                source_id=item["source_id"],
                collection_method="supplied_bytes",
                collected_at_utc=collected_at,
                collector=XFOR_COLLECTOR,
            ))
        bom = build_certificate_cbom(
            typed_records,
            serial_number=f"urn:uuid:{str(uuid.uuid4())}",
            include_source_id=True,
        )
        validate_cbom_document(bom, schema)
        cbom_path_obj = domain_dir / "certificate.cbom.json"
        write_json(cbom_path_obj, bom)
        cbom_path = str(cbom_path_obj.relative_to(output))
        cbom_status = "generated_and_validated_against_official_cyclonedx_1_6_schema"
        cbom_validation = "xfor_core.validate_cbom_document passed"

    summary = {
        "schema": "xfor.ct-ingestion-summary/0.1",
        "sector": sector,
        "root_domain": domain,
        "collection_mode": "passive_public_ct_search_index_only",
        "active_tls_connections": False,
        "dns_queries_to_target_domain": False,
        "collected_at_utc": collected_at,
        "completed_at_utc": utc_now(),
        "source_priority": ["crt.sh", "Cert Spotter APIv1 fallback_or_supplement"],
        "crt_sh": crt_summary,
        "cert_spotter": cert_summary,
        "unique_certificate_fingerprints": len(deduplicated),
        "certificates": [
            {
                "fingerprint_sha256": fp,
                "source_id": item["source_id"],
                "certificate_type": item["certificate_type"],
                "certificate_type_basis": item["certificate_type_basis"],
                "dns_names_from_index": item["dns_names_from_index"],
                "source_reference": item["source_reference"],
                "additional_source_references": item.get("additional_source_references", []),
                "der_path": item["der_path"],
                "pem_path": item["pem_path"],
                "der_size_bytes": item["der_size_bytes"],
            }
            for fp, item in sorted(deduplicated.items())
        ],
        "ct_log_id": "not_exposed_by_selected_index_response; not inferred",
        "ct_entry_index": "not_exposed_by_selected_index_response; not inferred",
        "inclusion_proof": "not_retrieved; no CT log inclusion proof is claimed",
        "cbom": {
            "status": cbom_status,
            "path": cbom_path,
            "validation": cbom_validation,
            "component_count": len(deduplicated) if cbom_path else 0,
        },
        "limitations": [
            "Cert Spotter APIv1 indexes unexpired issuances and may coalesce certificate and precertificate entries.",
            "crt.sh database IDs and Cert Spotter issuance IDs are not CT log entry indexes.",
            "No live TLS connection, DNS query to the target, trust validation, deployment inference, or ownership inference was performed.",
            "The N=2 pilot is a pipeline test only and is not a representative sector sample or security assessment.",
            "Certificates that cannot be retrieved or parsed are preserved as errors and are not included in CBOM components.",
            "A valid CycloneDX certificate CBOM is not a complete cryptographic inventory of the organization.",
        ],
        "errors": errors,
    }
    write_json(domain_dir / "certificate-inventory-records.json", inventory_records)
    write_json(domain_dir / "collection-summary.json", summary)
    write_manifests(domain_dir)

    print(json.dumps({
        "sector": sector,
        "domain": domain,
        "collection_status": (
            "completed_with_certificates" if deduplicated
            else "completed_without_parseable_certificates"
        ),
        "unique_certificates": len(deduplicated),
        "cbom_status": cbom_status,
        "errors": len(errors),
        "output_dir": str(domain_dir),
    }, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sector", required=True, choices=["energy", "healthcare"])
    parser.add_argument("--domain", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--schema", required=True, type=Path)
    args = parser.parse_args()
    return run(args.domain.lower().rstrip("."), args.sector, args.output, args.schema)


if __name__ == "__main__":
    raise SystemExit(main())
