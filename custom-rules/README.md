# Wazuh Custom Detection Rules

## Project
AI-Based Automated Threat Response Using Wazuh

## Detection Rules

| Rule ID | Level | Purpose |
|---|---|---|
| 100530 | 3 | Notepad process activity |
| 100531 | 3 | Chrome HTTPS connections excluding loopback |
| 100532 | 3 | DNS queries for iana.org and subdomains |
| 100520 | 5 | Windows Desktop object access auditing |
| 100540 | 10 | Five matching failed login events within 300 seconds |
| 100001 | 5 | Default Wazuh SSH authentication example |

## Integration
Rules are evaluated by the Wazuh manager against
decoded endpoint events and matching parent rules.

## Deployment
Rule files belong in /var/ossec/etc/rules/.
Replace YOUR_USERNAME in desktop_audit_rules.xml
with the actual monitored Windows username.

Desktop auditing requires appropriate Windows
audit policies and object auditing configuration.

## Source and Validation
Recovered from the November 22, 2026 project backup.
XML syntax validated. Fresh Wazuh runtime validation
and comparison with the latest deployment are pending.

## Attribution
Rule 100001 is an upstream Wazuh example.
Original Wazuh copyright notices are preserved.

## Reference
https://documentation.wazuh.com/current/user-manual/ruleset/
