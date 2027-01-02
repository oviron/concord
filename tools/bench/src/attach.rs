//! The flags of a load sent through a core that is already running.

use crate::runner::Attached;
use crate::socks::Entry;

pub fn core(text: &str) -> Result<Attached, String> {
    let (name, target) = text.split_once('=').ok_or(format!(
        "--attach {text}: expected NAME=pid:<N> or NAME=pkg:<name>"
    ))?;
    let pid = match target.split_once(':') {
        Some(("pid", pid)) => pid
            .parse()
            .map_err(|_| format!("--attach {text}: bad pid"))?,
        Some(("pkg", process)) => {
            let out = std::process::Command::new("pidof")
                .arg(process)
                .output()
                .map_err(|e| format!("pidof: {e}"))?;
            let text = String::from_utf8_lossy(&out.stdout);
            let mut pids = text.split_whitespace();
            let pid = pids
                .next()
                .and_then(|p| p.parse().ok())
                .ok_or(format!("no process named {process}"))?;
            if pids.next().is_some() {
                return Err(format!(
                    "more than one process named {process}; pass pid:<N>"
                ));
            }
            pid
        }
        _ => {
            return Err(format!(
                "--attach {text}: expected NAME=pid:<N> or NAME=pkg:<name>"
            ));
        }
    };
    Ok(Attached {
        name: name.to_string(),
        pid,
    })
}

pub fn uid(text: &str) -> Result<u32, String> {
    if let Some(package) = text.strip_prefix("pkg:") {
        let out = std::process::Command::new("pm")
            .args(["list", "packages", "-U", package])
            .output()
            .map_err(|e| format!("pm: {e}"))?;
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|l| {
                let rest = l.strip_prefix("package:")?;
                let (name, uid) = rest.split_once(" uid:")?;
                (name == package).then(|| uid.trim().parse().ok()).flatten()
            })
            .ok_or(format!("no package {package}"));
    }
    text.parse()
        .map_err(|_| format!("--load-uid {text}: expected a uid or pkg:<package>"))
}

pub fn via(text: &str) -> Result<Entry, String> {
    match text.split_once(':') {
        _ if text == "tun" => Ok(Entry::Tun),
        Some(("socks", address)) => address
            .parse()
            .map(Entry::Socks)
            .map_err(|_| format!("--via {text}: expected socks:HOST:PORT")),
        _ => Err(format!("--via {text}: expected socks:HOST:PORT or tun")),
    }
}
