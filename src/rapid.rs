//! Fast Linux checks. Independent state keeps scheduled checks from closing these incidents.
use crate::{notify, util, App};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};

type Signals = Map<String, String>;

#[derive(Default, Serialize, Deserialize, PartialEq, Clone)]
struct Ledger {
    files: Option<Signals>,
    pending: Signals,
    sent: Map<String, u64>,
}

fn label(path: &str) -> String {
    path.chars()
        .take(180)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "/._@-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn persistence() -> std::io::Result<Signals> {
    let mut files = Map::new();
    let mut paths: Vec<_> = [
        "/etc/crontab",
        "/etc/passwd",
        "/etc/sudoers",
        "/etc/ld.so.preload",
        "/etc/ssh/sshd_config",
    ]
    .into_iter()
    .map(std::path::PathBuf::from)
    .collect();
    for dir in [
        "/etc/cron.d",
        "/var/spool/cron/crontabs",
        "/var/spool/cron/atjobs",
        "/etc/systemd/system",
        "/etc/sudoers.d",
        "/etc/ssh/sshd_config.d",
    ] {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for e in entries {
            paths.push(e?.path());
        }
    }
    for line in fs::read_to_string("/etc/passwd")?.lines() {
        if let Some(home) = line.split(':').nth(5).filter(|s| s.starts_with('/')) {
            paths.push(Path::new(home).join(".ssh/authorized_keys"));
        }
    }
    for p in paths {
        let m = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        files.insert(
            p.to_string_lossy().into_owned(),
            format!("{}:{}:{}:{}", m.ino(), m.ctime(), m.ctime_nsec(), m.uid()),
        );
    }
    Ok(files)
}

fn temp(p: &[u8]) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"]
        .iter()
        .any(|s| p.starts_with(s.as_bytes()))
}

fn processes(signals: &mut Signals) -> std::io::Result<()> {
    for entry in fs::read_dir("/proc")? {
        let p = entry?.path();
        let Ok(pid) = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .parse::<u32>()
        else {
            continue;
        };
        let Ok(exe) = fs::read_link(p.join("exe")) else {
            continue;
        };
        let exe = exe.to_string_lossy();
        let name = exe.rsplit('/').next().unwrap_or_default();
        let reason = if temp(exe.as_bytes()) || exe.starts_with("/memfd:") {
            "temporary or memory executable"
        } else if name.starts_with("python")
            || name.starts_with("node")
            || matches!(
                name,
                "bash" | "dash" | "sh" | "perl" | "ruby" | "php" | "zsh" | "bun"
            )
        {
            use std::io::Read;
            let mut args = Vec::new();
            if let Ok(f) = fs::File::open(p.join("cmdline")) {
                let _ = f.take(8192).read_to_end(&mut args);
            }
            let mut argv = args.split(|b| *b == 0).skip(1);
            let Some(script) =
                argv.find(|a| !a.starts_with(b"-") || matches!(*a, b"-c" | b"-e" | b"-m"))
            else {
                continue;
            };
            if !temp(script)
                && (script.is_empty()
                    || script.starts_with(b"-")
                    || script.starts_with(b"/")
                    || !fs::read_link(p.join("cwd"))
                        .is_ok_and(|d| temp(d.as_os_str().as_encoded_bytes())))
            {
                continue;
            }
            "interpreter with temporary script"
        } else {
            continue;
        };
        let Ok(m) = p.metadata() else { continue };
        let uid = m.uid();
        let name = label(name);
        signals.insert(
            format!("exec/{uid}/{name}"),
            format!("{reason}, uid {uid}, pid {pid}, image {name}"),
        );
    }
    Ok(())
}

// Count distinct remote IPv4 addresses, excluding local and privileged listener ports.
fn fanout(signals: &mut Signals) -> std::io::Result<()> {
    let mut peers: Map<u32, Set<std::net::Ipv4Addr>> = Map::new();
    for line in fs::read_to_string("/proc/net/tcp")?.lines().skip(1) {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.len() < 8 || !matches!(f[3], "01" | "02") {
            continue;
        }
        let Some((_, port)) = f[1].split_once(':') else {
            continue;
        };
        if u16::from_str_radix(port, 16).unwrap_or_default() < 32768 {
            continue;
        }
        let Some((remote, _)) = f[2].split_once(':') else {
            continue;
        };
        let (Ok(addr), Ok(uid)) = (u32::from_str_radix(remote, 16), f[7].parse()) else {
            continue;
        };
        let ip = std::net::Ipv4Addr::from(addr.to_le_bytes());
        if !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() {
            peers.entry(uid).or_default().insert(ip);
        }
    }
    for (uid, ips) in peers {
        if ips.len() >= 32 {
            signals.insert(
                format!("fanout/{uid}"),
                format!(
                    "uid {uid} connected or connecting to {} public IPv4 addresses",
                    ips.len()
                ),
            );
        }
    }
    Ok(())
}

fn save(path: &Path, state: &Ledger) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec(state).map_err(|e| e.to_string())?)
        .and_then(|_| fs::rename(tmp, path))
        .map_err(|e| e.to_string())
}

pub fn watch(app: &App) -> Result<(), String> {
    if !cfg!(target_os = "linux") || !notify::telegram_configured() {
        return Err("watch requires Linux and Telegram configuration".into());
    }
    let path = app.paths.state_dir.join("rapid.json");
    fs::create_dir_all(&app.paths.state_dir).map_err(|e| e.to_string())?;
    let mut state: Ledger = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ledger::default(),
        Err(e) => return Err(e.to_string()),
    };
    let mut retry = 0;
    let mut delivery: Option<std::thread::JoinHandle<(Vec<String>, bool)>> = None;
    loop {
        let old = state.clone();
        let now = util::now();
        let mut signals = Signals::new();
        match persistence() {
            Ok(files) => {
                if let Some(prev) = state.files.replace(files.clone()) {
                    for p in prev.keys().chain(files.keys()) {
                        if prev.get(p) != files.get(p) {
                            let action = if !files.contains_key(p) {
                                "removed"
                            } else if !prev.contains_key(p) {
                                "created"
                            } else {
                                "changed"
                            };
                            signals.insert(format!("file/{p}"), format!("{} {action}", label(p)));
                        }
                    }
                }
            }
            Err(_) => {
                signals.insert("files".into(), "persistence scan failed".into());
            }
        }
        if processes(&mut signals).is_err() {
            signals.insert("proc".into(), "process scan failed".into());
        }
        if fanout(&mut signals).is_err() {
            signals.insert("tcp".into(), "connection scan failed".into());
        }
        state.sent.retain(|_, ts| now.saturating_sub(*ts) < 3600);
        for (key, value) in signals {
            if !state.sent.contains_key(&key) && !state.pending.contains_key(&key) {
                eprintln!("indicator: {value}");
                state.pending.insert(key, value);
            }
        }
        if old != state {
            save(&path, &state)?;
        }
        if delivery.as_ref().is_some_and(|job| job.is_finished()) {
            let (keys, ok) = delivery
                .take()
                .unwrap()
                .join()
                .map_err(|_| "sender stopped")?;
            if ok {
                eprintln!("Telegram accepted {} indicators", keys.len());
                for key in keys {
                    state.pending.remove(&key);
                    state.sent.insert(key, now);
                }
                save(&path, &state)?;
                retry = now + 5;
            } else {
                eprintln!("Telegram failed, pending indicators retained");
                retry = now + 30;
            }
        }
        if delivery.is_none() && now >= retry && !state.pending.is_empty() {
            let keys: Vec<_> = state.pending.keys().take(10).cloned().collect();
            let details = keys
                .iter()
                .map(|k| state.pending[k].as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let msg = format!(
                "🔴 Server Watch | {} | Security review needed\n{}\nInspect with sudo journalctl -u server-watch-rapid -n 40",
                app.host,details
            );
            delivery = Some(std::thread::spawn(move || {
                (keys, notify::send_telegram(&msg).is_ok())
            }));
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}
