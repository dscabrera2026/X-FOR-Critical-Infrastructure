# X-FOR Phase 2 CI staging branch

**Branch:** `ci/phase2-core-cyclonedx16-2026-12-20`  
**Purpose:** hosted validation of the narrowly scoped `xfor_core` source snapshot.  
**Status:** staging branch only; not a stable release and not a sector-validation claim.

The original `main` branch and historical repository materials are unchanged. The source archive at `ci-payload/xfor-core-source.tar.zst.b64.part-*` (six ordered base64 text fragments; reconstructed by the runner) contains the selected core, focused tests, CI smoke scripts, dependency lock, and its own `LICENSE`, `LICENSE_SCOPE.md`, and `NOTICE`. The scoped Apache-2.0 grant applies only to files described by the archive's `LICENSE_SCOPE.md`; it does not relicense legacy, historical, research-lab, database, or other root-repository material.

The archive SHA-256 is verified by the adjacent sidecar. The sidecar contains a relative filename and is checked from the runner's temporary working directory.

The workflow performs a focused active-core test run, downloads the official CycloneDX 1.6 schema from an immutable source revision and checks its Git blob ID, validates generated certificate CBOM output with CycloneDX CLI v0.33.1, performs JSON/XML round-trip checks, and then submits only a SHA-256 manifest digest to DigiCert's RFC 3161 service. The external timestamp job runs only after the preceding validation steps succeed.

Local baseline results remain separate from hosted CI results: the latest complete local suite was 286 passed / 1 skipped, focused local suite 61 passed / 1 skipped, and focused coverage 85.81%. The hosted workflow executes the selected active-core tests included in the archive and must be reported using its own run logs and artifact.

No real-sector certificate data is included in this branch. The CT Logs pilot domains are selected in `CTLOG_PILOT_SELECTION.md`; no CT records have yet been ingested. TLS endpoint observation remains a separate active point connection and is not part of the passive CT pilot.
