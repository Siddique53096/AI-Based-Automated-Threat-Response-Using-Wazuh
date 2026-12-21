# Kali Linux Endpoint Configuration

## Endpoint Details
- Operating System: Kali Linux
- Wazuh Agent Version: 4.14.6
- Lab Agent ID: 002
- Agent Name: KaliLinux

## Configured Log Sources
- Systemd Journal (journald)
- Nginx access and error logs
- Apache access and error logs
- Active response logs
- Package management logs (dpkg)
- Command-based monitoring

## File Integrity Monitoring
- System directories: /etc, /usr/bin, /usr/sbin
- Additional directories: /bin, /sbin, /boot
- Real-time monitoring: /opt/wazuh-fim-test
- Scheduled scan interval: 43200 seconds

## Configuration
The ossec.conf.example file is a sanitized copy of
the original Kali Linux Wazuh agent configuration.
Replace MANAGER_ADDRESS with your Wazuh manager address.

## Validation
- XML structure validation passed.
- File transfer integrity verified using SHA-256.
- Configured log sources do not guarantee live collection.
- Fresh runtime validation remains pending.

## Documentation
https://documentation.wazuh.com/current/installation-guide/wazuh-agent/
