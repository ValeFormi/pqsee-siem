//! Browser handoff for a reviewed community issue or a PR from a fork.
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

pub fn open(url: &str) {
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
            eprintln!("Open the printed link in your regular browser.");
            return;
        };
        let mut user = Command::new("/usr/bin/sudo");
        user.args(["-n", "-u", &format!("#{uid}"), "--"])
            .arg(browser.get_program())
            .args(browser.get_args());
        browser = user;
    }
    if !browser.arg(url).status().is_ok_and(|s| s.success()) {
        eprintln!(
            "Could not launch the browser. Open the printed link on a device signed in to GitHub."
        );
    }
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

fn issue_url(csv: &str) -> String {
    use std::fmt::Write;
    let mut url = String::from(
        "https://github.com/ncsa/pqsee/issues/new?title=Community+PQC+adoption+report&body=",
    );
    for byte in format!("```csv\n{csv}```").bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            url.push(byte as char);
        } else {
            write!(url, "%{byte:02X}").unwrap();
        }
    }
    url
}

pub fn offer_issue(csv: &str) {
    use std::io::{self, IsTerminal, Write};
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        println!(
            "To share later, see https://github.com/ncsa/pqsee/tree/main/community-pqc-adoption"
        );
        return;
    }
    println!("\nReview the community report before sharing:\n{csv}");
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
    let url = issue_url(csv);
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
fn issue_body_is_one_encoded_csv_block() {
    let url = issue_url("Montréal,US & #?+\n");
    assert!(url.ends_with("&body=%60%60%60csv%0AMontr%C3%A9al%2CUS%20%26%20%23%3F%2B%0A%60%60%60"));
    assert_eq!(url.matches('&').count(), 1);
}
