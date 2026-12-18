# X-FOR — Experimental CycloneDX CBOM Interoperability Specification

**Status:** research specification; not a production capability announcement.  
**Date:** 2026-12-18  
**Framework:** X-FOR — eXtended Forensic-Oriented Resilience

## Purpose

This document records a proposed interoperability direction for cryptographic inventory metadata between X-FOR and CycloneDX CBOM. It is deliberately a specification and research note, not a claim that the public repository contains an implementation, scanner, or validated CBOM producer/consumer.

## Proposed exchange boundary

The experimental adapter developed in a separate, non-public working copy currently maps X-FOR inventory records to CycloneDX cryptographic assets of type `algorithm`, and reads algorithm assets from CBOM 1.6/1.7 documents.

The intended mapping uses:

- CycloneDX `bomFormat: CycloneDX`;
- CycloneDX `specVersion: 1.7` for current export;
- `type: cryptographic-asset`;
- `cryptoProperties.assetType: algorithm`;
- `cryptoProperties.algorithmProperties` for algorithm attributes;
- a namespaced `xfor:` property prefix for selected X-FOR triage metadata.

## Information safety

The exchange must remain metadata-only. It must not export private keys, secret keys, passwords, access tokens, credentials, or key material. Related cryptographic material objects are outside the current X-FOR algorithm-triage model and must not be converted by inference.

## Evidence semantics

An exported CBOM describes supplied inventory claims. Export does not prove that the asset was discovered on a live system, that the algorithm is actually in use, or that the evidence is accurate. Each asset needs a source, collection method, collection timestamp, confidence level, and validation status before any claim of verified discovery can be made.

The proposed adapter currently uses an assumed software execution environment when that field is not grounded in observed evidence. This assumption must never be presented as discovered runtime fact; future schema mapping should require explicit provenance or leave the field unset.

## Scope limitations

The separate experimental adapter supports algorithm assets only. Certificate, protocol, key-material, and hardware asset types require additional explicit X-FOR data models and privacy controls. This specification is not a cryptographic scanner, compliance assessor, certification, or production hardening result.

## Required validation gates

1. Validate emitted and accepted CBOM documents against the complete official CycloneDX 1.7 JSON Schema.
2. Test with at least two independently maintained CBOM producers/consumers.
3. Test large inventories, duplicate identifiers, malformed input, Unicode identifiers, and round-trip stability.
4. Test secret redaction with sentinel values and negative test fixtures.
5. Preserve provenance and distinguish user-supplied, automatically discovered, vendor-documented, and independently verified data.
6. Ensure unknown algorithms remain unknown and require manual discovery; do not silently classify them as safe.
7. Keep results synthetic unless an authorized real inventory is supplied.

## Research references

- CycloneDX CBOM guide: https://github.com/CycloneDX/guides/blob/main/CBOM/en/0x10-Introduction.md
- CycloneDX specification repository and schemas: https://github.com/CycloneDX/specification
- CycloneDX cryptographic algorithm use case: https://cyclonedx.org/use-cases/cryptographic-algorithm/
- CycloneDX authoritative CBOM guide: https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf

## Publication note

This document is a proposed public research specification. It does not publish the private experimental adapter, test suite, operational configuration, or implementation internals. No production deployment or independent conformance assessment is claimed.
