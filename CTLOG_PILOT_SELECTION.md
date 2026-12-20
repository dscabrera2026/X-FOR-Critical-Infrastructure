# CT Logs pilot selection — 2026-12-20

**Status:** selected domains for the first passive pipeline pilot; no CT records have yet been ingested.

| Sector | Organization | Root domain | Selection basis |
|---|---|---|---|
| Electric energy | Austin Energy | `austinenergy.com` | The City of Austin identifies Austin Energy as its municipally owned electric utility; Austin Energy describes itself as a community-owned, not-for-profit City of Austin enterprise. |
| Healthcare | Community Hospital, Grand Junction, Colorado | `yourcommunityhospital.com` | The hospital identifies itself as an independent, non-profit acute-care organization, licensed for 60 beds, serving the Western Slope region of Colorado and eastern Utah. CMS Provider Data Catalog identifies Community Hospital (provider 060054) at 2351 G Road, Grand Junction, Colorado. |

## Sources for sector attribution

- Austin Energy institutional profile: https://austinenergy.com/en/about/company-profile
- City of Austin departmental performance record: https://services.austintexas.gov/budget/eperf/index.cfm?DEPT_CD=AE&fuseaction=home.department
- Community Hospital institutional profile: https://yourcommunityhospital.com/about-us
- CMS Provider Data Catalog dataset (hospital measures; provider 060054): https://data.cms.gov/provider-data/dataset/yv7e-xc69

The hospital's institutional page is the source for independent/non-profit status and the 60 licensed-bed figure. The CMS record corroborates the U.S. hospital provider's identity and address; it is not the source for ownership or bed count.

## Pilot protocol and interpretation

1. Query public Certificate Transparency logs for the two root domains only. Do not initiate TLS connections as part of this pilot.
2. Preserve CT log operator, log identifier, entry index or inclusion proof where available, certificate/precertificate distinction, source URI, UTC retrieval time, DER bytes, and SHA-256 fingerprint.
3. Record whether the SAN set includes the root domain or a subdomain. CT presence does not prove current deployment, validity, trust, or organizational ownership.
4. Deduplicate by SHA-256, parse the certificate, and generate CycloneDX 1.6 certificate assets.
5. Validate against the official CycloneDX 1.6 schema and a separate consumer before claiming interoperability.

The two-domain pilot (N = 2) proves only pipeline behavior. It is not a representative sector sample, a security assessment, or evidence of deployment/adoption. The later study should expand to 5–10 organizations per sector using explicit inclusion criteria.

No private keys, credentials, patient information, internal names, OT/ICS topology, or non-public organizational data are authorized for inclusion.
