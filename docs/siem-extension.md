# PQSee SIEM Extension v0.2

## Scope

PQSee core remains SIEM-neutral. Wazuh is the first supported SIEM adapter;
the adapter files live under `integrations/` and do not change PQSee capture,
TLS, SSH, QUIC, X.509, DNSSEC, archive, or JSONL code.

```text
SPAN / mirrored traffic
        -> PQSee passive sensor
        -> completed PQSee cryptographic observation
        -> /var/log/pqsee/events.jsonl
             |             |                 |
             |             |                 +-- Wazuh Semantic decoder/rule
             |             +-------------------- Wazuh Collector agent
             +--------------------------------- Event Export consumer
```

## Deployment profiles

### 1. Event Export

Use this profile when another application will consume JSONL directly. The
installer creates `/var/log/pqsee` and `/var/lib/pqsee`, checks the available
`pqsee` binary for `capture --event-output`, and prints:

```bash
pqsee capture \
  -i eth1 \
  --extended \
  -o /var/lib/pqsee/archive-<unique-run-id> \
  --event-output /var/log/pqsee/events.jsonl
```

The archive directory must be new or empty for each capture run. This profile
does not alter Wazuh.

### 2. Wazuh Collector Integration

This includes Event Export and configures an existing Wazuh 5 agent to tail
the JSONL file using:

```xml
<localfile>
  <location>/var/log/pqsee/events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

The installer looks only for `/var/ossec/etc/ossec.conf`. If it is absent, it
reports that an existing agent is required and leaves Event Export usable. If
present, it backs up the file, avoids adding a duplicate location, inserts the
block inside `<ossec_config>`, validates XML when `xmllint` or Python XML is
available, and restarts `wazuh-agent` only when it was already active and the
validation succeeded.

Organizations that centrally manage agents can distribute the same block
through their central agent configuration instead of editing the sensor.

### 3. Wazuh Semantic Integration

This includes the collector profile and supplies Wazuh 5 YAML assets. It does
not patch or connect to a Wazuh manager, indexer, or dashboard. A server
administrator must determine the existing root-decoder situation and follow
the appropriate two-integration workflow:

1. In a fresh Custom space with no root, create/import `pqsee-core` in the
   **Unclassified** category with the reference root decoder only, then create
   `pqsee` in the **Network Activity** category with the child decoder and
   example rule.
2. In a space with an existing root, do not import or replace another root;
   preserve its conditions, add both PQSee recognition predicates as OR
   branches, and create
   only the `pqsee` Network Activity integration with the child decoder and
   rule.

In either case, import the content in Draft, promote Draft -> Test, validate
with Log Test, promote Test -> Custom, and create the detector described below.

The intended data source is:

```text
wazuh-events-v5-network-activity
```

The detector is necessary because Wazuh 5 Security Analytics evaluates Sigma
rules through detectors; importing a rule alone does not create findings.

## Decoder behavior and field mappings

`core-pqsee-root.yaml` is a **reference root only** for a fresh custom space
with no existing root decoder. Its internal decoder name is
`decoder/core-wazuh-message/0`, which is the one shared root name used by the
Wazuh 5 space. It accepts the real file location or, for Wazuh Log Test, an
event whose raw JSON contains the PQSee schema marker:

```yaml
check: "regex_match($wazuh.protocol.location, '^/var/log/pqsee/events[.]jsonl$') OR regex_match($event.original, '.*\"schema\"[[:space:]]*:[[:space:]]*\"pqsee[.]event\".*')"
```

`pqsee.yaml` is always a child of `decoder/core-wazuh-message/0`. It
independently checks for the PQSee schema marker, parses `event.original` with
`parse_json()`, and requires the parsed `schema` value to equal `pqsee.event`
before applying its normalization mappings:

| PQSee source | WCS destination |
|---|---|
| `source.ip` | `source.ip` |
| `source.port` | `source.port` |
| `destination.ip` | `destination.ip` |
| `destination.port` | `destination.port` |
| `network.protocol` | `network.protocol` |
| `network.transport` | `network.transport` |
| `observer.product` | `observer.product` |
| `observer.version` | `observer.version` |
| `pqsee.connection_uid` | `event.id` |
| `event.record_type`, algorithm names | `tags` |
| corresponding algorithm classification | `event.reason` |
| algorithm `pqc` state | `tags` as `pqsee-pqc-true` or `pqsee-pqc-false` |

Missing source fields are not replaced with invented values. The decoder
leaves those mappings absent when an event does not contain them.

The numeric PQSee `@timestamp` is not copied to Wazuh `@timestamp`; Wazuh
owns that field as ingestion time. The raw value remains in `event.original`.

## Wazuh root decoder cases

Wazuh 5 has exactly one root decoder per Draft, Test, or Custom space.

### Case A: no custom root exists

1. Create/import `pqsee-core` in the **Unclassified** category with the
   supplied `core-pqsee-root.yaml` reference root decoder only.
2. Configure it to accept `/var/log/pqsee/events.jsonl`.
3. Set `decoder/core-wazuh-message/0` as the Draft space root decoder.
4. Create/import `pqsee` in the **Network Activity** category with the PQSee
   child decoder and example rule:

   ```yaml
   parents:
     - "decoder/core-wazuh-message/0"
   ```

### Case B: a custom root already exists

Do not create another root and do not overwrite the existing root. Preserve
all existing root conditions and add both PQSee recognition predicates as OR
branches. For example, if the existing root condition is:

```yaml
check:
  - event.original: starts_with("{")
```

the combined valid Wazuh 5 check is:

```yaml
check: starts_with($event.original, "{") OR regex_match($wazuh.protocol.location, '^/var/log/pqsee/events[.]jsonl$') OR regex_match($event.original, '.*\"schema\"[[:space:]]*:[[:space:]]*\"pqsee[.]event\".*')
```

For multiple existing conditions, preserve their complete logic on the left
side and OR both PQSee predicates shown above. This preserves the real source
location and the Log Test schema-marker paths. Then create the PQSee child
with parent `decoder/core-wazuh-message/0`.

## Example policy rule

`pqsee-non-pqc-ssh.yaml` is an **experimental, low-severity policy example**:

```text
event.dataset == pqsee
AND network.protocol == ssh
AND tags contains pqsee-pqc-false
```

It represents a PQC migration observation, not an assertion that classical
SSH is compromised. A detector must select the rule before it can generate a
finding.

## Validated Wazuh 5 workflow

After the Draft -> Test -> Custom promotion, create this detector in the
Custom space:

```text
Name: PQSee PQC Policy
Data source: wazuh-events-v5-network-activity
Space: Custom
Integration: pqsee
Rule: PQSee SSH negotiated without PQC
Schedule: 1 minute
```

Wazuh Log Test normally supplies `wazuh.protocol.location = "-"`, so the root
schema-marker branch admits the test event while the child independently
verifies `schema == pqsee.event`. After a fresh SSH event, verify a finding
such as:

```text
wazuh.rule.title:"PQSee SSH negotiated without PQC"
```

The validated Wazuh 5.0 sample used `curve25519-sha256`, `ssh-ed25519`,
`Modern Classical`, and `PQC = false`. The resulting finding included
`wazuh.agent.name`, `wazuh.integration.category`, `wazuh.integration.name`,
`wazuh.rule.title`, and `wazuh.rule.level`.

## Wazuh 5 limitations and assumptions

- The semantic assets use Wazuh 5 YAML decoders and Sigma-style YAML rules;
  they are not compatible with Wazuh 4 XML decoder/rule files.
- The active Custom space can have only one root decoder. If another custom
  integration already owns that root, do not import the reference root. Merge
  both PQSee recognition predicates into the existing root with OR and parent the PQSee
  child decoder from `decoder/core-wazuh-message/0`.
- The Wazuh agent path used by the installer is the requested
  `/var/ossec/etc/ossec.conf`. Wazuh manager paths and manager configuration
  are intentionally not touched.
- Server-side content requires administrative access and the Draft -> Test ->
  Custom promotion workflow.
