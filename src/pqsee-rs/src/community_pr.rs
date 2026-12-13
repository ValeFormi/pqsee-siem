//! Open GitHub's PR form for a report already committed to a contributor's fork.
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
