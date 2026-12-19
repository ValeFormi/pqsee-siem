//! Optional streaming events for live capture.
//!
//! The capture parsers still produce the native PQSee record first. This
//! module adapts that record at the existing `Sink` boundary, so parsers and
//! archive formats do not know about JSONL consumers.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use serde_json::{json, Map, Value};

use super::Kind;

/// A destination for one event per completed native PQSee record.
pub(crate) trait EventOutput {
    fn write_record(&mut self, kind: Kind, time: f64, record: &str) -> io::Result<()>;
    fn finish(&mut self) -> io::Result<()>;
}

/// Append-only JSON Lines output. Each event is flushed before the call
/// returns so a tailing SIEM agent can ingest it immediately.
pub(crate) struct JsonlEventWriter {
    writer: BufWriter<File>,
    interface: String,
}

impl JsonlEventWriter {
    pub(crate) fn new(path: &Path, interface: &str) -> io::Result<Self> {
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).write(true).append(true).open(path)?;
        Ok(JsonlEventWriter { writer: BufWriter::new(file), interface: interface.to_string() })
    }
}

fn endpoint(record: &Map<String, Value>, host: &str, port: &str) -> Value {
    let mut value = Map::new();
    if let Some(ip) = record.get(host) {
        value.insert("ip".to_string(), ip.clone());
    }
    if let Some(port) = record.get(port) {
        value.insert("port".to_string(), port.clone());
    }
    Value::Object(value)
}

fn algorithm(record: &Map<String, Value>, field: &'static str, catalog_field: &'static str) -> Option<Value> {
    let name = record.get(field)?.as_str()?;
    Some(json!({
        "field": field,
        "name": name,
        "pqc": crate::catalog::CATALOG.is_pq(catalog_field, name),
        "classification": crate::catalog::classify_posture(catalog_field, name),
    }))
}

fn algorithms(kind: Kind, record: &Map<String, Value>) -> Vec<Value> {
    let fields: &[(&str, &str)] = match kind {
        Kind::Ssl => &[("curve", "curve")],
        Kind::Ssh => &[("kex_alg", "kex_alg"), ("host_key_alg", "host_key_alg")],
        Kind::X509 => &[("certificate.key_alg", "certificate.key_alg"), ("certificate.sig_alg", "certificate.sig_alg")],
        Kind::Dnssec => &[],
    };
    fields.iter().filter_map(|(field, catalog_field)| algorithm(record, field, catalog_field)).collect()
}

fn protocol(kind: Kind) -> &'static str {
    match kind {
        Kind::Ssl => "tls",
        Kind::Ssh => "ssh",
        Kind::X509 => "x509",
        Kind::Dnssec => "dnssec",
    }
}

fn transport(kind: Kind, record: &Map<String, Value>) -> &'static str {
    if let Some(transport) = record.get("pqsee.transport").and_then(Value::as_str) {
        return if transport == "quic" { "quic" } else { "tcp" };
    }
    match kind {
        Kind::Ssl | Kind::Ssh => "tcp",
        Kind::X509 => "tls",
        Kind::Dnssec => "dns",
    }
}

fn event(kind: Kind, time: f64, record: Value, interface: &str) -> io::Result<Value> {
    let object = record.as_object().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "PQSee record is not a JSON object"))?;
    let timestamp = object.get("ts").cloned().unwrap_or_else(|| Value::from(time));
    let uid = object.get("uid").cloned().unwrap_or(Value::Null);
    let algorithms = algorithms(kind, object);
    let transport = transport(kind, object);
    Ok(json!({
        "@timestamp": timestamp,
        "schema": "pqsee.event",
        "schema_version": 1,
        "observer": {
            "product": "pqsee",
            "version": env!("CARGO_PKG_VERSION"),
            "interface": interface,
        },
        "event": {
            "type": "crypto_observation",
            "record_type": kind.name(),
        },
        "network": {
            "protocol": protocol(kind),
            "transport": transport,
        },
        "source": endpoint(object, "id.orig_h", "id.orig_p"),
        "destination": endpoint(object, "id.resp_h", "id.resp_p"),
        "pqsee": {
            "connection_uid": uid,
            "crypto": {
                "algorithms": algorithms,
            },
            "record": record.clone(),
        },
    }))
}

impl EventOutput for JsonlEventWriter {
    fn write_record(&mut self, kind: Kind, time: f64, line: &str) -> io::Result<()> {
        let record: Value = serde_json::from_str(line).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let event = event(kind, time, record, &self.interface)?;
        serde_json::to_writer(&mut self.writer, &event).map_err(|error| io::Error::other(error))?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }

    fn finish(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::{EventOutput, JsonlEventWriter, Kind};
    use serde_json::Value;
    use std::fs::File;
    use std::io::{self, Read};
    use std::path::Path;

    fn ssh_record() -> &'static str {
        r#"{"ts":1735689601.25,"uid":"Cabc123","id.orig_h":"192.0.2.10","id.orig_p":49822,"id.resp_h":"198.51.100.11","id.resp_p":22,"version":"SSH-2.0-OpenSSH_9.6","kex_alg":"curve25519-sha256","host_key_alg":"ssh-ed25519","auth_success":true}"#
    }

    fn lines(path: &Path) -> Vec<Value> {
        let mut text = String::new();
        File::open(path).unwrap().read_to_string(&mut text).unwrap();
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    #[test]
    fn emits_one_valid_event_and_preserves_the_native_record() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let mut writer = JsonlEventWriter::new(&path, "eth1").unwrap();
        writer.write_record(Kind::Ssh, 1735689601.25, ssh_record()).unwrap();

        let event = &lines(&path)[0];
        assert_eq!(event["schema"], "pqsee.event");
        assert_eq!(event["observer"]["interface"], "eth1");
        assert_eq!(event["event"]["record_type"], "ssh");
        assert_eq!(event["network"]["protocol"], "ssh");
        assert_eq!(event["source"]["ip"], "192.0.2.10");
        assert_eq!(event["destination"]["port"], 22);
        assert_eq!(event["pqsee"]["connection_uid"], "Cabc123");
        assert_eq!(event["pqsee"]["record"]["kex_alg"], "curve25519-sha256");
        assert_eq!(event["pqsee"]["crypto"]["algorithms"][0]["pqc"], false);
        assert_eq!(event["pqsee"]["crypto"]["algorithms"][0]["classification"], "Modern Classical");
    }

    #[test]
    fn appends_multiple_events_and_flushes_each_write() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let mut first = JsonlEventWriter::new(&path, "eth1").unwrap();
        first.write_record(Kind::Ssh, 1.0, ssh_record()).unwrap();
        first.finish().unwrap();
        drop(first);
        let mut second = JsonlEventWriter::new(&path, "eth1").unwrap();
        second.write_record(Kind::Ssh, 2.0, ssh_record()).unwrap();
        second.finish().unwrap();
        assert_eq!(lines(&path).len(), 2);
    }

    #[test]
    fn creates_parent_directories_and_reports_open_errors() {
        let directory = tempfile::tempdir().unwrap();
        let nested = directory.path().join("one").join("two").join("events.jsonl");
        JsonlEventWriter::new(&nested, "eth1").unwrap();
        assert!(nested.is_file());
        assert!(JsonlEventWriter::new(directory.path(), "eth1").is_err());
        let mut writer = JsonlEventWriter::new(&nested, "eth1").unwrap();
        assert!(writer.write_record(Kind::Ssh, 1.0, "not-json").is_err());
    }

    #[test]
    fn an_empty_stream_finishes_successfully() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let mut writer = JsonlEventWriter::new(&path, "eth1").unwrap();
        writer.finish().unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "");
    }

    #[test]
    fn preserves_quic_transport_and_tls_classification() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.jsonl");
        let mut writer = JsonlEventWriter::new(&path, "eth1").unwrap();
        writer
            .write_record(Kind::Ssl, 2.0, r#"{"ts":2.0,"uid":"Ctls","curve":"X25519MLKEM768","pqsee.transport":"quic","pqsee.quic_version":1,"client_curves":[4588,29]}"#)
            .unwrap();
        let event = &lines(&path)[0];
        assert_eq!(event["network"]["transport"], "quic");
        assert_eq!(event["pqsee"]["record"]["pqsee.quic_version"], 1);
        assert_eq!(event["pqsee"]["record"]["client_curves"][0], 4588);
        assert_eq!(event["pqsee"]["crypto"]["algorithms"][0]["pqc"], true);
        assert_eq!(event["pqsee"]["crypto"]["algorithms"][0]["classification"], "PQC / Hybrid");
    }

    #[test]
    fn archive_input_remains_the_native_record() {
        let directory = tempfile::tempdir().unwrap();
        let archive_path = directory.path().join("archive");
        let event_path = directory.path().join("events.jsonl");
        let mut archive = super::super::writer::HourlyWriter::new(&archive_path);
        let mut events = JsonlEventWriter::new(&event_path, "eth1").unwrap();
        archive.write(Kind::Ssh, 1.0, ssh_record()).unwrap();
        events.write_record(Kind::Ssh, 1.0, ssh_record()).unwrap();
        archive.finish().unwrap();

        let archived = archive_path.join(if cfg!(windows) { "1970-01-01/ssh.00_00_00-01_00_00.log.gz" } else { "1970-01-01/ssh.00:00:00-01:00:00.log.gz" });
        let mut lines = Vec::new();
        crate::gz::for_each_line(&archived, |line| {
            lines.push(String::from_utf8(line.to_vec()).unwrap());
            Ok::<(), io::Error>(())
        })
        .unwrap();
        assert_eq!(lines, [ssh_record()]);
    }
}

