# Windows Endpoint Configuration

## Project
AI-Based Automated Threat Response Using Wazuh

## Module Responsibility
Zain Ali Syed (GitHub: bebaZN)

## Environment
- Windows 10
- Wazuh Agent
- Agent ID in project lab: 001
- Agent name: Windows10

## Manager Connectivity
The Windows agent forwards collected security events
to the centralized Wazuh Manager.

## Configured Log Sources
- Windows Application
- Windows Security
- Windows System
- Sysmon Operational
- Wazuh Active Response logs

## File Integrity Monitoring
- Real-time Desktop monitoring
- File attribute monitoring
- Windows system directory monitoring
- Windows Startup folder monitoring
- Windows Registry monitoring
- Scheduled scan interval: 43200 seconds (12 hours)

## Configuration Template
The ossec.conf.example file is derived from the
project's Windows agent configuration.

Before using the template:
1. Replace MANAGER_ADDRESS with the manager address.
2. Replace YOUR_USERNAME with the Windows username.
3. Configure a suitable agent name.
4. Back up the existing agent configuration.
5. Validate compatibility before applying the configuration.

## Security
Agent authentication keys, runtime logs, installed
binaries and personal configuration values are excluded.

## Validation Status
The exported template passed XML syntax validation.
Fresh runtime validation of the sanitized template
is pending.

## Upstream Reference
https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html
