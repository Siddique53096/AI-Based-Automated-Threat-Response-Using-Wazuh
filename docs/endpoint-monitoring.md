# Endpoint Monitoring and Log Collection

## Architecture
Windows and Kali Linux endpoints forward security
events through Wazuh agents to the Wazuh manager
for decoding, rule matching and alert generation.

## Windows Log Collection
- Application Event Logs
- Security Event Logs
- System Event Logs
- Sysmon Operational Logs
- Active Response Logs

## Kali Linux Log Collection
- Systemd Journal
- Nginx Access and Error Logs
- Apache Access and Error Logs
- Package Management Logs (dpkg)
- Active Response Logs
- Command-based monitoring (360-second interval)

## File Integrity Monitoring

### Windows
- Real-time Desktop monitoring
- File creation, modification and deletion monitoring
- Windows system directories
- Windows registry monitoring
- Startup directory monitoring

### Kali Linux
- /etc
- /usr/bin
- /usr/sbin
- /bin
- /sbin
- /boot
- Real-time monitoring of /opt/wazuh-fim-test

Both endpoints use a scheduled FIM scan interval
of 43200 seconds (12 hours).

## SMB File Share Monitoring
Windows Security Event Logs provide visibility
into file share activity.

- Event ID 5140: Network share access
- Event ID 5145: Detailed file share access

The current Windows agent query does not exclude
Event ID 5140, but explicitly excludes Event ID 5145.
Live collection of these events requires validation.
The original event filtering configuration is preserved.

## Event Processing Workflow
1. Endpoint generates a security event.
2. Wazuh agent collects configured events.
3. Wazuh manager decodes and evaluates events.
4. Matching rules generate security alerts.
5. Alerts are forwarded to the Wazuh indexer.
6. Security analysts review alerts through dashboards.

## Configuration References
- ../endpoint-configs/windows/ossec.conf.example
- ../endpoint-configs/kali/ossec.conf.example
- ../endpoint-configs/windows/sysmon/wazuh-lab.xml

## Validation Status
Configuration review completed.
Fresh end-to-end runtime testing remains pending.
Configured sources do not guarantee live collection.

## Official References
https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/
https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/
