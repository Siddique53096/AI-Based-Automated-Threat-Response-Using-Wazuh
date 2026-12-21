# Cyber Threat Intelligence Integration

## Overview
Custom AlienVault OTX integration for Wazuh security
alert enrichment and indicator assessment.

## Components
- custom-otx: Integration launcher
- custom-otx.py: IOC extraction and enrichment processing
- cti/client.py: Indicator validation and OTX API lookup
- cti/store.py: SQLite cache management
- cti/cleanup.py: Cache maintenance
- rules/otx_rules.xml: Enrichment and pipeline test rules

## Supported IOC Types
IPv4, IPv6, Domain, URL, MD5, SHA1 and SHA256.

## Processing Workflow
1. Wazuh generates a selected security alert.
2. The integration extracts supported indicators.
3. Indicators undergo validation and cache lookup.
4. OTX provides threat intelligence enrichment.
5. Results are returned to Wazuh for rule evaluation.
6. Enriched alerts support analyst investigation.

## Enrichment Rules

| Rule ID | Level | Assessment |
|---|---|---|
| 100500 | 3 | Base enrichment result |
| 100501 | 3 | No pulse match |
| 100502 | 8 | Pulse match |
| 100503 | 5 | Review required |
| 100510 | 3 | Synthetic pipeline test |

## Security
API credentials must be configured separately.
Cache databases, diagnostic logs and credentials
are excluded from the public repository.

A pulse match requires analyst review.
No pulse match does not establish indicator safety.

## Validation
Source recovered from the November 22, 2026 backup.
Python syntax and XML fragment validation completed.
Fresh runtime testing remains pending.

## Project Scope
AI-based decision-making and automated response
remain future work.

## References
https://otx.alienvault.com/
https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html
