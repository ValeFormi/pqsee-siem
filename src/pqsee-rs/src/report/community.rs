//! Opt-in public report. Only allowlisted measures and coarse location leave this module.
use super::read_csv;
use serde::Deserialize;
use std::{io, path::Path};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Location {
    city: String,
    region: String,
    country: String,
}

impl Location {
    fn parse(bytes: &[u8]) -> Option<Self> {
        // Deserialize only these three fields. Never log the response or store the IP.
        let mut geo: Self = serde_json::from_slice(bytes).ok()?;
        let name = regex::Regex::new(r"^\p{L}[\p{L}\p{M}0-9 .'’()-]{0,79}$").unwrap();
        for field in [&mut geo.city, &mut geo.region] {
            if !name.is_match(field) {
                field.clear();
            }
        }
        if geo.country.len() != 2 || !geo.country.bytes().all(|c| c.is_ascii_uppercase()) {
            return None;
        }
        Some(geo)
    }

    fn lookup() -> Option<Self> {
        #[cfg(windows)]
        let curl =
            std::path::PathBuf::from(std::env::var_os("SystemRoot")?).join("System32/curl.exe");
        #[cfg(not(windows))]
        let curl = "/usr/bin/curl";
        let output = std::process::Command::new(curl)
            .args([
                "-q",
                "--fail",
                "--silent",
                "--max-time",
                "5",
                "--max-filesize",
                "16384",
                "https://ipinfo.io/json",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Self::parse(&output.stdout)
    }
}

pub fn export(directory: &Path, seconds: u64) -> io::Result<Option<(std::path::PathBuf, String)>> {
    write_report(directory, seconds, Location::lookup)
}

fn write_report(
    directory: &Path,
    seconds: u64,
    lookup: impl FnOnce() -> Option<Location>,
) -> io::Result<Option<(std::path::PathBuf, String)>> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let mut rows = Vec::new();
    for row in read_csv(&directory.join("daily-adoption.csv"))? {
        if row.len() != super::DAILY_HEADER.len() || row[0] != "TOTAL" {
            continue;
        }
        let (protocol, measure) = (row[2].as_str(), row[3].as_str());
        if !matches!(
            (protocol, measure),
            (
                "TLS",
                "hybrid_key_exchange" | "hybrid_key_exchange_established_only"
            ) | ("SSH", "hybrid_key_exchange" | "host_key")
                | ("X.509", "certificate_public_key" | "certificate_signature")
        ) {
            continue;
        }
        let number = |s: &str| s.parse::<u64>().map_err(|_| io::ErrorKind::InvalidData);
        let (total, known, pqc) = (number(&row[4])?, number(&row[5])?, number(&row[6])?);
        if pqc > known || known > total {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if total == 0 {
            continue;
        }
        let pct = if known == 0 {
            String::new()
        } else {
            format!("{:.6}", 100.0 * pqc as f64 / known as f64)
        };
        rows.push(format!("{protocol},{measure},{total},{known},{pqc},{pct}"));
    }
    if rows.is_empty() {
        return Ok(None);
    }
    let geo = lookup().unwrap_or_else(|| {
        eprintln!("IPinfo lookup unavailable. Leaving city, state and country blank.");
        Location::default()
    });
    let mut csv = String::from(concat!(
        "pqsee_version,os,duration_seconds,city,state,country,protocol,measure,",
        "log_records_in_scope,records_with_algorithm,pqc_records,pqc_pct_of_records_with_algorithm\n"
    ));
    for row in rows {
        csv.push_str(&format!(
            "{},{},{seconds},{},{},{},{row}\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            geo.city,
            geo.region,
            geo.country
        ));
    }
    let hash = format!("{:x}", Sha256::digest(csv.as_bytes()));
    let path = directory.join(format!("community-pqc-adoption-{}.csv", &hash[..16]));
    // A capture run via sudo must leave a report the invoking user can read.
    std::fs::File::create_new(&path)?.write_all(csv.as_bytes())?;
    Ok(Some((path, csv)))
}

#[test]
fn community_pqc_adoption_only_exports_allowlisted_totals_and_recomputes_percentages() {
    let dir = tempfile::tempdir().unwrap();
    let daily = dir.path().join("daily-adoption.csv");
    std::fs::write(
        &daily,
        "header\n2026-01-01,1,TLS,hybrid_key_exchange,3,2,1,50,1\nTOTAL,1,SSH,secret,3,2,1,,\n",
    )
    .unwrap();
    assert!(
        write_report(dir.path(), 30, || unreachable!())
            .unwrap()
            .is_none()
    );
    std::fs::write(&daily, "header\nTOTAL,1,TLS,hybrid_key_exchange,3,2,1,secret,secret\nTOTAL,1,SSH,host_key,1,0,0,,\n").unwrap();
    let (path, preview) = write_report(dir.path(), 30, || Location::parse(
        r#"{"city":"Montréal","region":"Quebec","country":"CA","ip":"192.0.2.1","hostname":"secret"}"#.as_bytes()
    )).unwrap().unwrap();
    let csv = std::fs::read_to_string(path).unwrap();
    assert_eq!(csv, preview);
    assert_eq!(csv.lines().count(), 3);
    assert!(csv.contains(",30,Montréal,Quebec,CA,TLS,hybrid_key_exchange,3,2,1,50.000000\n"));
    assert!(csv.ends_with(",30,Montréal,Quebec,CA,SSH,host_key,1,0,0,\n"));
    assert!(!csv.contains("secret"));
    assert!(!csv.contains("192.0.2.1"));
    std::fs::write(&daily, "header\nTOTAL,1,SSH,host_key,1,0,1,,\n").unwrap();
    assert!(write_report(dir.path(), 30, || unreachable!()).is_err());
}

#[test]
fn rejects_untrusted_location_fields() {
    let geo =
        Location::parse(br#"{"city":"=SUM(A1)","region":"bad,field","country":"US"}"#).unwrap();
    assert!(geo.city.is_empty() && geo.region.is_empty());
    assert!(Location::parse(br#"{"country":"192.0.2.1"}"#).is_none());
    assert!(Location::parse(b"unavailable").is_none());
}
