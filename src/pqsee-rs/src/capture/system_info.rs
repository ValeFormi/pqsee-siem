//! Local, opt-in information about the machine running the analysis.
//! Collect once per run. Never query hostnames, addresses, or remote services.
//! The OS version and link speed also feed the opt-in community report.

#[derive(Clone, Debug)]
pub struct SystemInfo {
    os: String,
    kernel: String,
    cpu: String,
    network: String,
}

fn clean(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

impl SystemInfo {
    /// A replay describes the analysis machine, not the original capture host.
    pub fn collect(interface: Option<&str>) -> Self {
        let (os, kernel, model) = platform();
        let mut cpu = std::env::consts::ARCH.to_string();
        if let Ok(count) = std::thread::available_parallelism() {
            cpu.push_str(&format!(
                ", {count} logical CPU{}",
                if count.get() == 1 { "" } else { "s" }
            ));
        }
        if !model.is_empty() {
            cpu.push_str(&format!(", {}", clean(&model)));
        }
        Self {
            os: clean(&os),
            kernel: clean(&kernel),
            cpu,
            network: interface.map(clean).unwrap_or_else(|| "file replay".into()),
        }
    }

    pub fn kernel(&self) -> &str {
        &self.kernel
    }

    pub fn cpu(&self) -> &str {
        &self.cpu
    }

    pub(super) fn rows(&self, tcp: u64, udp: u64) -> [(&'static str, String); 2] {
        [
            ("System", format!("{} | Kernel {} | CPU {}", self.os, self.kernel, self.cpu)),
            (
                "Network",
                format!(
                    "{} | TCP {tcp} segments | UDP {udp} datagrams",
                    self.network
                ),
            ),
        ]
    }

    /// The same footer below the final plain-text report.
    pub fn report(&self, summary: &super::Summary) -> String {
        self.rows(summary.tcp_segments, summary.udp_datagrams)
            .map(|(label, value)| format!("{label:<10}{value}"))
            .join("\n")
    }
}

/// The OS name and version for the community report, such as "macOS 26.7.3",
/// "Ubuntu 24.04.1 LTS" or "Windows NT 10.0.26100".
pub fn os_version() -> String {
    let (os, kernel, _) = platform();
    let version = if cfg!(windows) { format!("{os} {kernel}") } else { os };
    clean(&version)
}

/// The negotiated link speed of `interface` in Mbit/s, when the system reports one.
pub fn link_speed_mbps(interface: &str) -> Option<u64> {
    let bits = link_speed(interface)?;
    (bits >= 1_000_000).then_some(bits / 1_000_000)
}

#[cfg(target_os = "linux")]
fn link_speed(interface: &str) -> Option<u64> {
    // The kernel reports Mbit/s, or -1 when the link is down or unknown.
    if interface.contains('/') || interface.starts_with('.') {
        return None;
    }
    let mbps: i64 = std::fs::read_to_string(format!("/sys/class/net/{interface}/speed")).ok()?.trim().parse().ok()?;
    u64::try_from(mbps).ok()?.checked_mul(1_000_000)
}

#[cfg(target_os = "macos")]
fn link_speed(interface: &str) -> Option<u64> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list that freeifaddrs releases below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut speed = None;
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: each entry and its name stay valid until freeifaddrs; the
        // data of an AF_LINK address is the interface's if_data.
        unsafe {
            let ifa = &*entry;
            if !ifa.ifa_addr.is_null()
                && i32::from((*ifa.ifa_addr).sa_family) == libc::AF_LINK
                && !ifa.ifa_data.is_null()
                && std::ffi::CStr::from_ptr(ifa.ifa_name).to_bytes() == interface.as_bytes()
            {
                speed = Some(u64::from((*(ifa.ifa_data as *const libc::if_data)).ifi_baudrate));
                break;
            }
            entry = ifa.ifa_next;
        }
    }
    // SAFETY: list came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(list) };
    speed.filter(|&bits| bits > 0)
}

#[cfg(windows)]
fn link_speed(interface: &str) -> Option<u64> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2};
    let alias: Vec<u16> = interface.encode_utf16().chain([0]).collect();
    // SAFETY: MIB_IF_ROW2 is plain data; the alias is NUL terminated and the
    // row is writable, keyed by the LUID that the alias names.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0 || GetIfEntry2(&mut row) != 0 {
            return None;
        }
        // Windows reports u64::MAX when the speed is unknown.
        Some(row.ReceiveLinkSpeed).filter(|&bits| bits > 0 && bits != u64::MAX)
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn link_speed(_: &str) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn platform() -> (String, String, String) {
    fn read(path: &str) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }
    let os = read("/etc/os-release")
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .unwrap_or("Linux")
        .trim_matches(['"', '\''])
        .to_owned();
    let kernel = read("/proc/sys/kernel/osrelease");
    let cpu = read("/proc/cpuinfo")
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            matches!(name.trim(), "model name" | "Hardware").then(|| value.trim().to_owned())
        })
        .unwrap_or_default();
    (
        os,
        if kernel.is_empty() {
            "unknown".into()
        } else {
            kernel
        },
        cpu,
    )
}

#[cfg(target_os = "macos")]
fn platform() -> (String, String, String) {
    fn query(command: &str, args: &[&str]) -> String {
        std::process::Command::new(command)
            .args(args)
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .unwrap_or_default()
    }
    let version = query("/usr/bin/sw_vers", &["-productVersion"]);
    let kernel = query("/usr/bin/uname", &["-r"]);
    let cpu = query("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]);
    (format!("macOS {version}"), format!("Darwin {kernel}"), cpu)
}

#[cfg(windows)]
fn platform() -> (String, String, String) {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::{Registry::*, SystemInformation::OSVERSIONINFOW};
    use windows_sys::core::w;

    let mut info = OSVERSIONINFOW::default();
    info.dwOSVersionInfoSize = std::mem::size_of_val(&info) as u32;
    // SAFETY: the size field identifies the live, writable version buffer.
    let kernel = if unsafe { RtlGetVersion(&mut info) } == 0 {
        format!(
            "NT {}.{}.{}",
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
        )
    } else {
        "NT".to_owned()
    };

    let mut buf = [0u16; 256];
    let mut bytes = std::mem::size_of_val(&buf) as u32;
    // SAFETY: both names are NUL terminated and bytes bounds the UTF-16 buffer.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"),
            w!("ProcessorNameString"),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    let cpu = if result == 0 {
        String::from_utf16_lossy(&buf[..buf.iter().position(|&x| x == 0).unwrap_or(buf.len())])
    } else {
        String::new()
    };
    ("Windows".into(), kernel, cpu)
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn platform() -> (String, String, String) {
    (std::env::consts::OS.into(), "unknown".into(), String::new())
}

#[test]
fn os_version_and_link_speed_are_plain() {
    let version = os_version();
    assert!(!version.is_empty() && !version.contains(','), "{version}");
    assert_eq!(link_speed_mbps("no-such-interface0"), None);
    assert_eq!(link_speed_mbps("../etc"), None);
}
