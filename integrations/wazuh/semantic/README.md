# Wazuh Semantic Integration

These assets target Wazuh 5 Ruleset Management. They are YAML decoders and
Sigma-style rules, not legacy Wazuh 4 XML content.

## Assets and WCS output

- `decoder/core-pqsee-root.yaml` is a **reference root only** for a fresh
  custom space with no existing root. Its decoder name is
  `decoder/core-wazuh-message/0`. Wazuh 5 has one shared root decoder per
  Draft/Test/Custom space; do not import this file or replace an existing
  production root.
- `decoder/pqsee.yaml` is always a child of
  `decoder/core-wazuh-message/0`. It parses `event.original`, verifies
  `schema == "pqsee.event"`, and normalizes valid WCS fields.
- `rules/pqsee-non-pqc-ssh.yaml` is a conservative, low-severity example
  policy rule.

PQSee-specific searchable semantics use valid WCS fields rather than custom
`labels.pqsee_*` fields:

- connection UID -> `event.id`
- crypto classification -> `event.reason`
- protocol, algorithm names, and PQC policy state -> `tags`

For the validated SSH event, normalization produces tags equivalent to:

```text
pqsee
ssh
curve25519-sha256
ssh-ed25519
pqsee-pqc-false
```

The numeric PQSee `@timestamp` is not copied to Wazuh `@timestamp`; Wazuh
owns that field as ingestion time.

## Root decoder cases

### Case A: no custom root exists

1. Create/import `pqsee-core` in the **Unclassified** category. It contains
   the supplied reference root decoder only.
2. The reference root is named `decoder/core-wazuh-message/0` and accepts
   either the real agent file location or a schema-marked PQSee event for Log
   Test:

   ```yaml
   check: "regex_match($wazuh.protocol.location, '^/var/log/pqsee/events[.]jsonl$') OR regex_match($event.original, '.*\"schema\"[[:space:]]*:[[:space:]]*\"pqsee[.]event\".*')"
   ```

3. Create/import `pqsee` in the **Network Activity** category. It contains
   the PQSee child decoder and the example rule.
4. Set `decoder/core-wazuh-message/0` as the Draft root decoder.

### Case B: a custom root already exists

1. Do **not** create another root decoder and do **not** overwrite the
   existing `decoder/core-wazuh-message/0`.
2. Preserve every existing root condition and add both PQSee recognition
   predicates with OR. For example, if the existing condition is:

   ```yaml
   check:
     - event.original: starts_with("{")
   ```

   the valid combined expression is:

   ```yaml
   check: starts_with($event.original, "{") OR regex_match($wazuh.protocol.location, '^/var/log/pqsee/events[.]jsonl$') OR regex_match($event.original, '.*\"schema\"[[:space:]]*:[[:space:]]*\"pqsee[.]event\".*')
   ```

   Keep all organization-specific conditions; add both PQSee OR branches.
3. Create/import `pqsee` in the **Network Activity** category with the child
   decoder and rule. The child remains under
   `decoder/core-wazuh-message/0`.

## Validated Wazuh 5 workflow

1. Create/import the integrations according to Case A or Case B above.
2. Set the Draft root decoder to `decoder/core-wazuh-message/0`.
3. Promote **Draft -> Test**.
4. Validate the event with Wazuh Log Test.
5. Promote **Test -> Custom**.
6. Create this detector:

   ```text
   Name:
   PQSee PQC Policy

   Data source:
   wazuh-events-v5-network-activity

   Space:
   Custom

   Integration:
   pqsee

   Rule:
   PQSee SSH negotiated without PQC

   Schedule:
   1 minute
   ```

7. Generate a fresh PQSee SSH event.
8. Verify the finding, for example with:

   ```text
   wazuh.rule.title:"PQSee SSH negotiated without PQC"
   ```

Validated finding fields included:

```text
wazuh.agent.name            pqsee-sensor
wazuh.integration.category  network-activity
wazuh.integration.name      pqsee
wazuh.rule.title            PQSee SSH negotiated without PQC
wazuh.rule.level            low
```

## Log Test behavior

Wazuh Log Test normally supplies:

```text
wazuh.protocol.location = "-"
```

instead of the real agent file path. The reference root therefore accepts
either the actual `/var/log/pqsee/events.jsonl` location or a PQSee schema
marker in `event.original`. The child still parses the JSON and verifies:

```text
schema == pqsee.event
```

This is intentional and required for usable Log Test validation.

## Validated with Wazuh 5.0

The following path was proven end to end:

```text
mirrored SSH traffic
-> PQSee sensor
-> JSONL event
-> Wazuh agent
-> PQSee custom decoder
-> WCS-normalized network-activity event
-> PQSee non-PQC SSH rule
-> Wazuh detector
-> Wazuh finding
```

The validated sample used:

```text
curve25519-sha256
ssh-ed25519
Modern Classical
PQC = false
```

This does not claim exhaustive validation of every PQSee protocol or future
Wazuh version. Server-side content requires Wazuh administrator access.
