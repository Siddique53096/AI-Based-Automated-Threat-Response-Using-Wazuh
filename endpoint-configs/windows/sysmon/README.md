# Sysmon Integration

## Configuration
- Sysmon schema version: 4.82
- Hash algorithm: SHA-256
- Log channel: Microsoft-Windows-Sysmon/Operational

## Configured Event Monitoring
- Event ID 1: Process creation
- Event ID 3: Selected network connections
- Event ID 11: Desktop file creation
- Event ID 22: DNS queries
- Event ID 23: File deletion (disabled by empty include filter)

## Monitored Network Applications
- Google Chrome
- Microsoft Edge
- Mozilla Firefox
- Windows PowerShell
- PowerShell Core
- cURL

## Wazuh Integration
The Windows Wazuh agent collects Sysmon Operational
events through its eventchannel configuration.
Events are forwarded to the Wazuh manager for
decoding, rule matching and alert generation.

## Configuration Usage
Replace YOUR_USERNAME with the actual Windows username
before applying wazuh-lab.xml.

## Validation
XML parsing passed. Fresh runtime validation is pending.
The original Sysmon configuration remains unchanged.

## Reference
https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
