# PQSee SIEM Extension v0.2

PQSee remains the passive sensor and produces the canonical, SIEM-neutral
JSONL stream. This directory contains optional consumers of that stream.

```text
network / SPAN traffic
        |
        v
PQSee capture and protocol parsers
        |
        v
canonical JSONL: /var/log/pqsee/events.jsonl
        |
        +--> Event Export: an application consumes JSONL directly
        |
        +--> Wazuh Collector: existing Wazuh 5 agent tails JSONL
        |
        +--> Wazuh Semantic: collector + PQSee Wazuh 5 decoder + WCS labels
                              + optional PQSee policy rule
```

## Profiles

The one installer, `../installer/install.sh`, selects one deployment profile:

1. **Event Export** creates `/var/log/pqsee` and `/var/lib/pqsee`, checks for
   a PQSee binary with `--event-output` when one is available, and prints the
   canonical capture command. It does not touch Wazuh.
2. **Wazuh Collector Integration** includes Event Export and adds the reusable
   agent `<localfile>` block when an existing
   `/var/ossec/etc/ossec.conf` is present. It backs up the file, avoids
   duplicates, validates XML where possible, and restarts only an already
   active `wazuh-agent` after a successful change.
3. **Wazuh Semantic Integration** includes the collector behavior and stages
   the Wazuh 5 decoder and example rule paths. Server-side import, testing,
   promotion, and detector creation remain manual.

The Wazuh integration is an adapter outside PQSee core. Other SIEM adapters
can be added here without changing PQSee capture or protocol parsing.
