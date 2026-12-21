# Wazuh SIEM Deployment

## Project
AI-Based Automated Threat Response Using Wazuh

## Module Responsibility
Zain Ali Syed (GitHub: bebaZN)

## Deployment Environment
- Windows 10
- WSL2 Ubuntu
- Docker Desktop
- Docker Compose
- Wazuh 4.14.6
- Single-node architecture

## Core Components
- Wazuh Manager
- Wazuh Indexer
- Wazuh Dashboard

## Service Ports
- 1514: Agent communication
- 1515: Agent enrollment
- 55000: Wazuh Manager API
- 9200: Wazuh Indexer API
- 443: Wazuh Dashboard HTTPS

## Configuration Preparation

Before deployment:

1. Copy .env.example to .env.
2. Configure valid service credentials.
3. Copy internal_users.yml.example to internal_users.yml.
4. Replace password hash placeholders with valid bcrypt hashes.
5. Copy wazuh.yml.example to wazuh.yml.
6. Configure API credentials and the enrollment host address.
7. Ensure credentials match across all services.

## Deployment Commands

Generate SSL certificates:

    docker compose -f generate-indexer-certs.yml run --rm generator

Start Wazuh services:

    docker compose up -d

Check service status:

    docker compose ps

## Security

Actual credentials, private keys, certificates, databases,
logs and runtime data are excluded from version control.

This configuration is intended for an academic lab.
Disk threshold protection and transport hostname
verification require review before production deployment.

## Integration Status

This module contains the base SIEM deployment.
Custom OTX integration is maintained separately.

The sanitized repository configuration requires local
credential preparation and deployment validation.

## Upstream Attribution

Based on the official Wazuh Docker project:
https://github.com/wazuh/wazuh-docker

Original Wazuh copyright and license are preserved.
See the accompanying LICENSE file.

Project-specific deployment and configuration work
is documented separately from upstream Wazuh development.
