# X-FOR — Experimental CycloneDX CBOM Interoperability

**Status:** experimental research implementation; not a production capability.  
**Date:** 2026-12-18  
**Framework:** X-FOR — eXtended Forensic-Oriented Resilience

## Purpose and boundary

This branch introduces a narrowly scoped Python adapter for exchanging X-FOR cryptographic inventory metadata with CycloneDX CBOM. It exports algorithm assets as CycloneDX 1.7 and imports algorithm assets from CBOM 1.6/1.7 documents. The implementation is intentionally separate from the framework's restricted core.

## Data model

The adapter maps inventory records to CycloneDX components with type cryptographic-asset, cryptoProperties.assetType=algorithm, and algorithmProperties. Selected X-FOR inventory fields are preserved in namespaced xfor: component properties.

Recognized primitives follow the CycloneDX 1.7 vocabulary. Unknown or ambiguous algorithms remain unknown. NIST security categories are emitted only for exact recognized standardized parameter-set identifiers; partial or vendor-suffixed names do not inherit a category.

## Information safety

The exchange is metadata-only. It does not export or import private keys, secret keys, passwords, access tokens, credentials, or related key material. Non-algorithm cryptographic asset types are skipped by this adapter. Do not place secrets in inventories or CBOM files supplied to it.

## Evidence semantics

An exported CBOM describes supplied inventory claims. It does not prove that assets were discovered on a live system, that an algorithm is in use, or that any claim is accurate. executionEnvironment is omitted unless the inventory explicitly supplies a valid CycloneDX 1.7 value; even then it remains a supplied assertion, not independently discovered runtime evidence.

The current inventory model does not yet enforce source, collection method, confidence, or validation evidence. Such provenance is a planned extension, not a completed capability.

## Current limitations

- Algorithm assets only; certificate, protocol, hardware and related-material models remain out of scope.
- The adapter is not a discovery scanner, cryptographic auditor, compliance assessor, certification, or production deployment.
- The current dataset is synthetic and must not be represented as operational evidence.
- Schema validation is delegated to a separate command using pinned official CycloneDX 1.7 schemas.
- Independent interoperability testing with additional CBOM producers and consumers remains pending.

## Reproducible commands

    python -m pip install pytest -r requirements-cbom-validation.txt
    python -m pytest -q tests/test_cbom_interop.py
    python scripts/xfor_cbom.py export examples/crypto_inventory_synthetic.json /tmp/xfor.cbom.json --component-name "X-FOR Synthetic Inventory" --component-version "4.8.1-experimental"
    python scripts/xfor_cbom.py import /tmp/xfor.cbom.json /tmp/xfor.inventory.json

The GitHub Actions workflow downloads official JSON schemas at pinned revision 52dc6af1178c975df9b4e880ed34fee682daa7de, runs regression tests, and validates a synthetic export.

## Acceptance gates

1. Official schema validation workflow must pass.
2. At least two independent CBOM producer/consumer tools must interoperate with the adapter.
3. Large inventory, Unicode, malformed-input, and round-trip tests must pass.
4. Provenance fields and evidence classification must be added before treating inventory as verified discovery.

## References

- CycloneDX 1.7 JSON schema: https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/schema/bom-1.7.schema.json
- CycloneDX cryptography definitions: https://github.com/CycloneDX/specification/blob/52dc6af1178c975df9b4e880ed34fee682daa7de/schema/cryptography-defs.schema.json
- CycloneDX CBOM guide: https://github.com/CycloneDX/guides/blob/main/CBOM/en/0x10-Introduction.md

## Publication note

This is an experimental research contribution. No stable X-FOR release, production deployment, certification, or independent conformance review is claimed.
