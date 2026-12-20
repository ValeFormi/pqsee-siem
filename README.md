# PQSee SIEM Extension

**Experimental SIEM integration layer for PQSee — `siem-v0.2-rc1`**

This project extends PQSee with continuous, machine-consumable cryptographic telemetry and optional SIEM integration.

The design keeps the PQSee capture and protocol-analysis functionality SIEM-neutral while exposing cryptographic observations as a continuous JSONL event stream that can be consumed by external security-monitoring platforms.

> This is an experimental extension and is not an official PQSee release.

## What this extension adds

The extension currently provides three selectable deployment profiles:

| Profile | Description | Wazuh server changes |
| --- | --- | --- |
| **Event Export** | Continuous SIEM-neutral JSONL cryptographic telemetry | None |
| **Wazuh Collector** | Event Export plus collection by an existing Wazuh agent | None |
| **Wazuh Semantic** | Collector plus Wazuh 5 normalization, an example PQC-policy rule, detector, and findings | Adds custom Wazuh content to an existing deployment |

The three profiles are part of the same release and are selected at installation time.

Wazuh 5 is currently the first supported SIEM integration.

## Architecture

```text
                    +----------------------+
Network traffic --->|        PQSee         |
                    | cryptographic sensor |
                    +----------+-----------+
                               |
                               | SIEM-neutral JSONL
                               v
                    /var/log/pqsee/events.jsonl
                               |
                  +------------+-------------+
                  |                          |
                  v                          v
          External consumer            Wazuh agent
                                             |
                                             v
                                      Wazuh Manager
                                             |
                                  +----------+----------+
                                  |                     |
                             Collector only       PQSee semantic
                                                   integration
                                                        |
                                                        v
                                             WCS normalization
                                                        |
                                                        v
                                                policy detector
                                                        |
                                                        v
                                                     finding
```

## Deployment profiles

### 1. Event Export

Use PQSee as a continuous cryptographic telemetry sensor without requiring a SIEM.

Example:

```bash
pqsee capture \
  -i eth1 \
  --extended \
  -o /var/lib/pqsee/archive-$(date -u +%Y%m%dT%H%M%SZ) \
  --event-output /var/log/pqsee/events.jsonl
```

Each line in `events.jsonl` is an independent structured JSON event.

This mode can be used with any downstream platform able to consume JSONL telemetry.

### 2. Wazuh Collector

The Wazuh Collector profile configures an existing Wazuh agent to collect:

```text
/var/log/pqsee/events.jsonl
```

The installer adds the corresponding `localfile` configuration only when this profile is selected.

It does not install or replace the Wazuh server.

### 3. Wazuh Semantic

The Wazuh Semantic profile extends an existing Wazuh 5 deployment with:

- PQSee event normalization;
- a Wazuh 5 YAML decoder;
- Wazuh Common Schema mapping;
- an example PQC migration-policy rule;
- a detector workflow;
- findings generated from PQSee cryptographic observations.

Server-side administrative access is required to add the custom Wazuh content.

The semantic integration is intentionally separated from the PQSee capture and protocol-analysis core.

## Quick start

Run the installer on the Linux PQSee sensor:

```bash
sudo bash installer/install.sh
```

or select a profile directly:

```bash
sudo bash installer/install.sh --profile event-export
sudo bash installer/install.sh --profile wazuh-collector
sudo bash installer/install.sh --profile wazuh-semantic
```

## Documentation

- [SIEM Extension deployment guide](docs/siem-extension.md)
- [Wazuh integration guide](integrations/wazuh/README.md)
- [Wazuh semantic workflow](integrations/wazuh/semantic/README.md)
- [Installer profiles](installer/install.sh)

## Validated end-to-end path

`siem-v0.2-rc1` has been validated with Wazuh 5 using live mirrored SSH traffic:

```text
network traffic
    ↓
PQSee
    ↓
continuous JSONL event stream
    ↓
Wazuh agent
    ↓
PQSee Wazuh decoder
    ↓
Wazuh Common Schema event
    ↓
PQC policy rule
    ↓
detector
    ↓
finding
```

A validated SSH observation included:

```text
Key exchange:     curve25519-sha256
Host key:         ssh-ed25519
Classification:   Modern Classical
PQC:              false
```

The included example rule treats this as a **PQC migration-policy observation**.

It does not imply that classical SSH is compromised or inherently insecure.

## Design goals

The extension follows several principles:

- keep PQSee SIEM-neutral;
- expose structured cryptographic observations through a versioned event interface;
- avoid embedding SIEM policy into the capture engine;
- support optional SIEM-specific adapters;
- allow deployment without requiring a SIEM;
- avoid installing or replacing an existing SIEM infrastructure.

The JSONL event interface is intended to make additional integrations possible in the future without modifying PQSee protocol parsing.

## Release status

Current release candidate:

```text
siem-v0.2-rc1
```

This release is experimental and intended for research, evaluation, and integration testing.

## Upstream project

This work extends **PQSee**, an open-source project for measuring post-quantum cryptography adoption in network communications.

Original PQSee project:  
https://github.com/ncsa/pqsee

PQSee website:  
https://pqsee.com/
