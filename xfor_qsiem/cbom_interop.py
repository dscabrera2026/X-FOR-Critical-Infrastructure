"""Experimental X-FOR/CycloneDX CBOM adapter. Metadata only; no key material or secrets."""
from __future__ import annotations
import math
import re
from datetime import datetime, timezone
from uuid import uuid4


class CBOMInteroperabilityError(ValueError):
    """Raised for invalid X-FOR inventory or CBOM input."""


ENVIRONMENTS = {"software-plain-ram", "software-encrypted-ram", "software-tee", "hardware", "other", "unknown"}
SECTORS = {"healthcare", "energy", "telecommunications", "water", "transportation", "financial", "public_services", "other"}
CRITICALITY = {"critical", "high", "medium", "low"}
TEXT_FIELDS = ("asset_id", "sector", "criticality", "evidence_status", "updateability")
BOOL_FIELDS = ("internet_exposed", "firmware_or_root_of_trust")
NIST_LEVELS = {
    "ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5,
    "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
    "SLH-DSA-SHA2-128S": 1, "SLH-DSA-SHA2-128F": 1,
    "SLH-DSA-SHA2-192S": 3, "SLH-DSA-SHA2-192F": 3,
    "SLH-DSA-SHA2-256S": 5, "SLH-DSA-SHA2-256F": 5,
    "SLH-DSA-SHAKE-128S": 1, "SLH-DSA-SHAKE-128F": 1,
    "SLH-DSA-SHAKE-192S": 3, "SLH-DSA-SHAKE-192F": 3,
    "SLH-DSA-SHAKE-256S": 5, "SLH-DSA-SHAKE-256F": 5,
}


def _alg(value):
    return value.strip().upper().replace("_", "-")


def _primitive(name):
    if name.startswith("ML-KEM"): return "kem"
    if name.startswith(("DH-", "DHE-", "ECDH-", "X25519", "X448")) or name in {"DH", "DHE", "ECDH"}: return "key-agree"
    if name.startswith(("ML-DSA", "SLH-DSA", "ECDSA", "ED25519", "ED448", "DSA", "RSA-PSS", "RSASSA-PSS")): return "signature"
    if name.startswith("RSA"): return "pke"
    if name.startswith("HMAC"): return "mac"
    if name.startswith("SHAKE"): return "xof"
    if name.startswith(("SHA", "MD5", "BLAKE2", "BLAKE3")): return "hash"
    if name.startswith(("AES", "ARIA", "CAMELLIA", "SM4")):
        return "ae" if any(x in name for x in ("-GCM", "-CCM", "-SIV", "-POLY1305")) else "block-cipher"
    if name.startswith("CHACHA"): return "ae" if "POLY1305" in name else "stream-cipher"
    return "unknown"


def _functions(name, primitive):
    if name.startswith("ML-KEM"): return ["keygen", "encapsulate", "decapsulate"]
    if name.startswith(("ML-DSA", "SLH-DSA", "ECDSA", "ED25519", "ED448", "DSA", "RSA-PSS", "RSASSA-PSS")):
        return ["keygen", "sign", "verify"]
    if name.startswith(("ECDH-", "DH-", "DHE-", "X25519", "X448")) or name in {"DH", "DHE", "ECDH"}:
        return ["keygen", "keyderive"]
    if primitive in {"ae", "block-cipher", "stream-cipher"}: return ["encrypt", "decrypt"]
    if primitive in {"hash", "xof"}: return ["digest"]
    if primitive == "mac": return ["tag"]
    return None


def _timestamp(value):
    if value is None:
        return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", value):
        raise CBOMInteroperabilityError("timestamp must be RFC 3339 date-time with timezone")
    try: parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc: raise CBOMInteroperabilityError("invalid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None: raise CBOMInteroperabilityError("timestamp needs timezone")
    return value


def _validate_record(record, index):
    aid, name = record.get("asset_id"), record.get("algorithm")
    if not isinstance(aid, str) or not aid.strip(): raise CBOMInteroperabilityError(f"record {index}: asset_id required")
    if not isinstance(name, str) or not name.strip(): raise CBOMInteroperabilityError(f"record {index}: algorithm required")
    for key, allowed in (("sector", SECTORS), ("criticality", CRITICALITY)):
        if key in record and (not isinstance(record[key], str) or record[key].lower() not in allowed):
            raise CBOMInteroperabilityError(f"record {index}: invalid {key}")
    for key in TEXT_FIELDS:
        if key in record and (not isinstance(record[key], str) or not record[key].strip()):
            raise CBOMInteroperabilityError(f"record {index}: invalid {key}")
    for key in BOOL_FIELDS:
        if key in record and not isinstance(record[key], bool): raise CBOMInteroperabilityError(f"record {index}: {key} must be boolean")
    if "data_retention_years" in record:
        v = record["data_retention_years"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
            raise CBOMInteroperabilityError(f"record {index}: invalid data_retention_years")
    if "dependency_count" in record:
        v = record["dependency_count"]
        if isinstance(v, bool) or not isinstance(v, int) or v < 0: raise CBOMInteroperabilityError(f"record {index}: invalid dependency_count")
    return aid.strip(), _alg(name)


def _properties(record):
    props = []
    for key in TEXT_FIELDS:
        if key in record: props.append({"name": f"xfor:{key}", "value": record[key].strip()})
    for key in BOOL_FIELDS:
        if key in record: props.append({"name": f"xfor:{key}", "value": str(record[key]).lower()})
    for key in ("data_retention_years", "dependency_count"):
        if key in record: props.append({"name": f"xfor:{key}", "value": str(record[key])})
    return props


def export_xfor_inventory_to_cbom(records, *, component_name, component_version="unspecified", timestamp=None):
    """Export supplied X-FOR metadata to CycloneDX 1.7; unknown algorithms stay unknown."""
    if not isinstance(records, list) or not records: raise CBOMInteroperabilityError("records must be a non-empty list")
    if not isinstance(component_name, str) or not component_name.strip(): raise CBOMInteroperabilityError("component_name required")
    if not isinstance(component_version, str) or not component_version.strip(): raise CBOMInteroperabilityError("component_version required")
    stamp, seen, components = _timestamp(timestamp), set(), []
    for i, record in enumerate(records):
        if not isinstance(record, dict): raise CBOMInteroperabilityError(f"record {i} must be object")
        aid, name = _validate_record(record, i)
        ref = f"xfor:crypto-asset/{aid}"
        if ref in seen: raise CBOMInteroperabilityError(f"duplicate asset_id: {aid}")
        seen.add(ref)
        primitive = _primitive(name)
        alg = {"primitive": primitive}
        functions = _functions(name, primitive)
        if functions: alg["cryptoFunctions"] = functions
        if name in NIST_LEVELS:
            alg["nistQuantumSecurityLevel"] = NIST_LEVELS[name]
            alg["parameterSetIdentifier"] = name
        env = record.get("execution_environment")
        if env is not None:
            if not isinstance(env, str) or env not in ENVIRONMENTS: raise CBOMInteroperabilityError(f"record {i}: invalid execution_environment")
            alg["executionEnvironment"] = env
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg},
            "properties": _properties(record),
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": f"urn:uuid:{uuid4()}", "version": 1,
        "metadata": {"timestamp": stamp, "component": {"type": "application", "name": component_name.strip(), "version": component_version.strip()}},
        "components": components,
    }


def _parse_property(key, value, index):
    if not key.startswith("xfor:"): return None
    field = key[5:]
    if not isinstance(value, str): raise CBOMInteroperabilityError(f"component {index}: {key} must be text")
    if field in TEXT_FIELDS:
        if not value.strip(): raise CBOMInteroperabilityError(f"component {index}: empty {key}")
        return field, value
    if field in BOOL_FIELDS:
        if value not in {"true", "false"}: raise CBOMInteroperabilityError(f"component {index}: invalid {key}")
        return field, value == "true"
    if field == "data_retention_years":
        try: number = float(value)
        except ValueError as exc: raise CBOMInteroperabilityError(f"component {index}: invalid {key}") from exc
        if not math.isfinite(number) or number < 0: raise CBOMInteroperabilityError(f"component {index}: invalid {key}")
        return field, int(number) if number.is_integer() else number
    if field == "dependency_count":
        if not re.fullmatch(r"\d+", value): raise CBOMInteroperabilityError(f"component {index}: invalid {key}")
        return field, int(value)
    return None


def import_cbom_to_xfor_inventory(document):
    """Import algorithm assets only; skip libraries, certificates, protocols and key material."""
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise CBOMInteroperabilityError("document must be a CycloneDX BOM")
    if document.get("specVersion") not in {"1.6", "1.7"}: raise CBOMInteroperabilityError("only CBOM 1.6 and 1.7 supported")
    components = document.get("components")
    if not isinstance(components, list): raise CBOMInteroperabilityError("components must be array")
    result, refs, ids = [], set(), set()
    for i, comp in enumerate(components):
        if not isinstance(comp, dict): raise CBOMInteroperabilityError(f"component {i} must be object")
        ref = comp.get("bom-ref")
        if ref is not None:
            if not isinstance(ref, str) or not ref.strip() or ref in refs: raise CBOMInteroperabilityError(f"invalid or duplicate bom-ref: {ref}")
            refs.add(ref)
        if comp.get("type") != "cryptographic-asset": continue
        crypto = comp.get("cryptoProperties")
        if not isinstance(crypto, dict) or crypto.get("assetType") != "algorithm": continue
        name = comp.get("name")
        if not isinstance(name, str) or not name.strip(): raise CBOMInteroperabilityError(f"component {i}: algorithm name required")
        alg = crypto.get("algorithmProperties", {})
        if not isinstance(alg, dict): raise CBOMInteroperabilityError(f"component {i}: algorithmProperties must be object")
        record = {"asset_id": ref or f"cbom-component-{i}", "algorithm": name.strip()}
        env = alg.get("executionEnvironment")
        if env is not None:
            if not isinstance(env, str) or env not in ENVIRONMENTS: raise CBOMInteroperabilityError(f"component {i}: invalid executionEnvironment")
            record["execution_environment"] = env
        props = comp.get("properties", [])
        if not isinstance(props, list): raise CBOMInteroperabilityError(f"component {i}: properties must be array")
        seen = set()
        for prop in props:
            if not isinstance(prop, dict) or not isinstance(prop.get("name"), str): continue
            key = prop["name"]
            if key.startswith("xfor:"):
                if key in seen: raise CBOMInteroperabilityError(f"duplicate X-FOR property: {key}")
                seen.add(key)
                parsed = _parse_property(key, prop.get("value"), i)
                if parsed: record[parsed[0]] = parsed[1]
        aid = record["asset_id"]
        if not isinstance(aid, str) or not aid.strip() or aid in ids: raise CBOMInteroperabilityError(f"invalid or duplicate X-FOR asset_id: {aid}")
        ids.add(aid)
        result.append(record)
    return result
