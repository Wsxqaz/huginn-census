use std::fs;
use std::io;
use std::path::Path;

use crate::report::HostInfo;

/// Effective UID of this process, read from /proc so no libc binding is needed.
pub fn effective_uid() -> io::Result<u32> {
    let status = fs::read_to_string("/proc/self/status")?;
    parse_effective_uid(&status).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no Uid line in /proc/self/status",
        )
    })
}

/// `Uid:` lists real, effective, saved and filesystem UIDs; we want the second.
fn parse_effective_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
}

/// The active mode is the bracketed entry, e.g. `none [integrity] confidentiality`.
fn parse_lockdown(s: &str) -> Option<String> {
    let start = s.find('[')? + 1;
    let end = s[start..].find(']')? + start;
    Some(s[start..end].to_string())
}

fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// A 0/1 switch file; anything but `0` counts as on.
fn read_switch(path: impl AsRef<Path>) -> Option<bool> {
    read_trimmed(path).map(|s| s != "0")
}

pub fn host_info() -> HostInfo {
    HostInfo {
        hostname: read_trimmed("/proc/sys/kernel/hostname"),
        kernel_release: read_trimmed("/proc/sys/kernel/osrelease"),
        lockdown: read_trimmed("/sys/kernel/security/lockdown").and_then(|s| parse_lockdown(&s)),
        ftrace_enabled: read_switch("/proc/sys/kernel/ftrace_enabled"),
        kprobes_enabled: read_switch("/sys/kernel/debug/kprobes/enabled"),
        active_lsms: read_trimmed("/sys/kernel/security/lsm").map(|s| parse_lsms(&s)),
    }
}

/// `/sys/kernel/security/lsm` is a comma-separated list, e.g.
/// `lockdown,capability,yama,apparmor`.
fn parse_lsms(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_uid_is_second_field() {
        let status = "Name:\thuginn\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(status), Some(0));
    }

    #[test]
    fn lockdown_picks_bracketed_mode() {
        assert_eq!(
            parse_lockdown("none [integrity] confidentiality\n").as_deref(),
            Some("integrity")
        );
        assert_eq!(
            parse_lockdown("[none] integrity confidentiality").as_deref(),
            Some("none")
        );
        assert_eq!(parse_lockdown("garbage"), None);
    }

    #[test]
    fn active_lsms_are_comma_separated() {
        assert_eq!(
            parse_lsms("lockdown,capability,yama,apparmor\n"),
            vec!["lockdown", "capability", "yama", "apparmor"]
        );
        let host = HostInfo {
            active_lsms: Some(parse_lsms("lockdown,capability,apparmor")),
            ..Default::default()
        };
        assert_eq!(host.bpf_lsm_active(), Some(false));
        let host = HostInfo {
            active_lsms: Some(parse_lsms("lockdown,capability,selinux,bpf")),
            ..Default::default()
        };
        assert_eq!(host.bpf_lsm_active(), Some(true));
        assert_eq!(HostInfo::default().bpf_lsm_active(), None);
    }

    #[test]
    fn switches_off_are_listed() {
        let host = HostInfo {
            ftrace_enabled: Some(false),
            kprobes_enabled: Some(true),
            ..Default::default()
        };
        assert_eq!(host.hooks_switched_off(), vec!["kernel.ftrace_enabled=0"]);
        let host = HostInfo {
            kprobes_enabled: Some(false),
            ..Default::default()
        };
        assert_eq!(host.hooks_switched_off(), vec!["kprobes/enabled=0"]);
        assert!(HostInfo::default().hooks_switched_off().is_empty());
    }
}
