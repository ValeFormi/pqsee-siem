//! Browser handoff for a reviewed community issue or a PR from a fork, and
//! handoffs to a Box upload page or an email draft.
use std::path::Path;
use std::process::Command;

pub fn compare_url(head: &str) -> Result<String, &'static str> {
    let invalid = "Expected OWNER:BRANCH, for example octocat:community-report";
    let (owner, branch) = head.split_once(':').ok_or(invalid)?;
    // Accept common GitHub names without allowing URL query or fragment injection.
    if owner.is_empty()
        || owner.starts_with('-')
        || owner.ends_with('-')
        || !owner
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || branch.starts_with('-')
        || branch.ends_with('.')
        || branch.contains("..")
        || branch
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.') || part.ends_with(".lock"))
        || !branch
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
    {
        return Err(invalid);
    }
    Ok(format!(
        "https://github.com/ncsa/pqsee/compare/main...{owner}:{branch}?quick_pull=1&title=Add+community+PQC+adoption+report&template=community-pqc-adoption.md"
    ))
}

/// A Box link to share reports through: an https URL on box.com, such as a
/// File Request link, with nothing a shell or browser could misread.
pub fn box_url(url: &str) -> Result<String, &'static str> {
    let invalid = "Expected a Box link such as https://app.box.com/f/0123abcd";
    let rest = url.strip_prefix("https://").ok_or(invalid)?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default().to_ascii_lowercase();
    let on_box = host == "box.com" || host.ends_with(".box.com");
    let plain = url.bytes().all(|c| c.is_ascii_graphic() && !b"\"'<>\\`{}|^".contains(&c));
    if !on_box || !plain || host.contains('@') || host.contains(':') || url.len() > 300 {
        return Err(invalid);
    }
    Ok(url.to_string())
}

/// An email address to send reports to, plain enough for a mailto link.
pub fn email_address(address: &str) -> Result<String, &'static str> {
    let pattern = regex::Regex::new(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$").unwrap();
    if address.len() > 254 || !pattern.is_match(address) {
        return Err("Expected an email address such as pqc-reports@example.org");
    }
    Ok(address.to_string())
}

fn encode(text: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            write!(out, "%{byte:02X}").unwrap();
        }
    }
    out
}

/// The report and its metadata, as two CSV code blocks.
fn blocks(csv: &str, metadata: &str) -> String {
    format!("```csv\n{csv}```\n\n```csv\n{metadata}```")
}

/// A draft email with the report and its metadata in the body; a draft too
/// long for a mailto link asks to attach the files instead.
fn mailto(address: &str, csv: &str, metadata: &str, files: &[&Path]) -> String {
    let subject = encode("Community PQC adoption report");
    let mut body = format!("PQSee community PQC adoption report and metadata.\n\n{}\n", blocks(csv, metadata));
    let mut url = format!("mailto:{address}?subject={subject}&body={}", encode(&body));
    if url.len() > 8000 {
        body = String::from("Please find the PQSee community PQC adoption report and its metadata attached:\n");
        for file in files {
            body.push_str(&format!("{}\n", file.file_name().unwrap_or_default().to_string_lossy()));
        }
        url = format!("mailto:{address}?subject={subject}&body={}", encode(&body));
    }
    url
}

/// Open the Box upload page and show the two files to drop on it.
pub fn share_box(url: &str, files: &[&Path]) {
    println!("\nUpload these files on the Box page:");
    for file in files {
        println!("  {}", file.display());
    }
    println!("{url}");
    if !launch(url) {
        eprintln!("Could not launch the browser. Open the Box link above in your browser.");
    }
    if let Some(folder) = files.first().and_then(|file| file.parent()) {
        reveal(folder);
    }
}

/// Open an email draft to `address` with the report and its metadata.
pub fn share_email(address: &str, csv: &str, metadata: &str, files: &[&Path]) {
    let url = mailto(address, csv, metadata, files);
    println!("\nOpening an email draft to {address}. Review it, then send it from your mail app.");
    let attach = |why: &str| {
        println!("{why} Attach these files:");
        for file in files {
            println!("  {}", file.display());
        }
    };
    if !url.contains("%60%60%60csv") {
        attach("The report is too long for the draft body.");
    }
    if !launch(&url) {
        attach(&format!("Could not open a mail app. Email {address} yourself."));
    }
}

/// Show a folder in the file manager.
fn reveal(folder: &Path) {
    if folder.to_str().is_some_and(|folder| !launch(folder)) {
        eprintln!("Could not open the folder. Find the files at the printed paths.");
    }
}

pub fn open(url: &str) {
    if !launch(url) {
        eprintln!("Could not launch the browser. Open the printed link on a device signed in to GitHub.");
    }
}

/// Open a link or folder with the desktop handler. False if nothing opened it.
fn launch(url: &str) -> bool {
    // Pass the URL as a single argument, without a shell. Always leave a copyable link.
    #[cfg(target_os = "macos")]
    let mut browser = Command::new("open");
    #[cfg(windows)]
    let mut browser = {
        let mut cmd = Command::new("rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    };
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let mut browser = if std::env::var_os("WSL_DISTRO_NAME").is_some() {
        let mut cmd = Command::new("/mnt/c/Windows/System32/rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    } else {
        Command::new("xdg-open")
    };
    // Never launch a desktop browser as root after a privileged capture.
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        let Some(uid) = std::env::var("SUDO_UID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v > 0)
        else {
            return false;
        };
        let mut user = Command::new("/usr/bin/sudo");
        user.args(["-n", "-u", &format!("#{uid}"), "--"])
            .arg(browser.get_program())
            .args(browser.get_args());
        browser = user;
    }
    // The handler's own errors, such as xdg-open trying text browsers, are noise here.
    browser.arg(url).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success())
}

#[test]
fn link_selects_the_report_template_and_fork() {
    let url = compare_url("octo-cat:reports/2026-12_01.csv").unwrap();
    assert!(url.starts_with(
        "https://github.com/ncsa/pqsee/compare/main...octo-cat:reports/2026-12_01.csv?quick_pull=1&"
    ));
    assert!(url.ends_with("&template=community-pqc-adoption.md"));
}

#[test]
fn rejects_ambiguous_heads_and_query_injection() {
    for bad in [
        "", "abc", ":name", "abc:", "abc:a..b", "a:b?x", "a:b&x", "a:b#x", "a:b:c", "a:../x",
        "a:b c",
    ] {
        assert!(compare_url(bad).is_err());
    }
}

fn issue_url(csv: &str, metadata: &str) -> String {
    format!(
        "https://github.com/ncsa/pqsee/issues/new?title=Community+PQC+adoption+report&body={}",
        encode(&blocks(csv, metadata))
    )
}

pub fn offer_issue(csv: &str, metadata: &str) {
    use std::io::{self, IsTerminal, Write};
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        println!(
            "To share later, see https://github.com/ncsa/pqsee/tree/main/community-pqc-adoption"
        );
        return;
    }
    println!("\nReview the community report before sharing:\n{csv}\nand its metadata:\n{metadata}");
    println!(
        "Opening the link sends the CSV, including location, to GitHub and may save it in browser history."
    );
    println!("Creating the issue makes the report and your GitHub identity public.");
    print!("Open the prefilled issue? [y/N] (p = print link only) ");
    let mut answer = String::new();
    if io::stdout().flush().is_err() || io::stdin().read_line(&mut answer).is_err() {
        return;
    }
    let launch = match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => true,
        "p" => false,
        _ => return,
    };
    let url = issue_url(csv, metadata);
    if url.len() > 8000 {
        println!(
            "This report is too long for a prefilled link. Use the manual submission instructions at https://github.com/ncsa/pqsee/tree/main/community-pqc-adoption"
        );
        return;
    }
    println!("{url}");
    if launch {
        open(&url);
    }
}

#[test]
fn issue_body_is_two_encoded_csv_blocks() {
    let url = issue_url("Montréal,US & #?+\n", "section,field,value\n");
    assert!(url.ends_with(
        "&body=%60%60%60csv%0AMontr%C3%A9al%2CUS%20%26%20%23%3F%2B%0A%60%60%60%0A%0A%60%60%60csv%0Asection%2Cfield%2Cvalue%0A%60%60%60"
    ));
    assert_eq!(url.matches('&').count(), 1);
}

#[test]
fn box_links_and_addresses_are_plain() {
    assert!(box_url("https://app.box.com/f/0123abcd").is_ok());
    assert!(box_url("https://illinois.app.box.com/f/0123abcd").is_ok());
    for bad in ["http://app.box.com/f/1", "https://box.com.evil.org/f/1", "https://evil.org/box.com",
                "https://user@app.box.com/f/1", "https://app.box.com:8443/f/1", "https://app.box.com/f/a b",
                "https://app.box.com/f/\"x", "file:///etc/passwd"] {
        assert!(box_url(bad).is_err(), "{bad}");
    }
    assert!(email_address("pqc-reports@example.org").is_ok());
    for bad in ["", "a@b", "a b@example.org", "a@example.org?cc=x@y.org", "a@example.org&body=x", "@example.org"] {
        assert!(email_address(bad).is_err(), "{bad}");
    }
}

#[test]
fn mailto_carries_the_files_or_asks_for_attachments() {
    let files = [Path::new("/tmp/community-pqc-adoption-0123.csv"), Path::new("/tmp/community-pqc-adoption-0123-metadata.csv")];
    let url = mailto("a@example.org", "h\nr\n", "section,field,value\n", &files);
    assert!(url.starts_with("mailto:a@example.org?subject=Community%20PQC%20adoption%20report&body="));
    assert!(url.contains("%60%60%60csv%0Ah%0Ar%0A%60%60%60") && url.contains("section%2Cfield%2Cvalue"));
    assert_eq!(url.matches('&').count(), 1);
    let long = "x".repeat(9000);
    let url = mailto("a@example.org", &long, "", &files);
    assert!(url.len() < 1000 && url.contains("community-pqc-adoption-0123-metadata.csv") && !url.contains("/tmp"));
}
