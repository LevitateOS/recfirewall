//! Where everything is, and the variables that move it for a test.

use std::path::PathBuf;
use std::sync::OnceLock;

pub struct Paths {
    pub config: PathBuf,
    /// The last rules that worked, and what was left behind of firewalld's.
    pub state_dir: PathBuf,
    /// What the running service says about itself, and the locks.
    pub run_dir: PathBuf,
    pub firewalld_etc: PathBuf,
    pub firewalld_usr: PathBuf,
    /// `None`: found on [`SEARCH`].
    pub nft: Option<PathBuf>,
    /// Runs in place of systemctl or rc-service.
    pub start_service: Option<PathBuf>,
}

/// Where programs are looked for, whatever PATH the caller had.
pub const SEARCH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub fn paths() -> &'static Paths {
    static PATHS: OnceLock<Paths> = OnceLock::new();
    PATHS.get_or_init(|| {
        let follow = follows_variables();
        let get = |name: &str| {
            follow
                .then(|| std::env::var_os(name))
                .flatten()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let or = |name: &str, usual: &str| get(name).unwrap_or_else(|| usual.into());
        Paths {
            config: or("RECFIREWALL_CONFIG", "/etc/recfirewall.toml"),
            state_dir: or("RECFIREWALL_STATE_DIR", "/var/lib/recfirewall"),
            run_dir: or("RECFIREWALL_RUN_DIR", "/run/recfirewall"),
            firewalld_etc: or("RECFIREWALL_FIREWALLD_ETC", "/etc/firewalld"),
            firewalld_usr: or("RECFIREWALL_FIREWALLD_USR", "/usr/lib/firewalld"),
            nft: get("RECFIREWALL_NFT"),
            start_service: get("RECFIREWALL_START_SERVICE"),
        }
    })
}

/// The computer's own root — or any process outside a user namespace that still
/// holds effective capabilities — never follows a variable, so nobody who may
/// only run this program with raised rights can point it at files of their own.
/// Everybody else has no more rights than they came with: an ordinary account,
/// and root of a user namespace, which is where the tests run.
fn follows_variables() -> bool {
    // SAFETY: both calls only read a number.
    let (root, raised) = unsafe { (libc::geteuid() == 0, libc::getauxval(libc::AT_SECURE) != 0) };
    if raised {
        return false;
    }
    // Unsure counts as the computer's own root.
    let own_namespace = std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|map| {
        !map.trim().is_empty() && !map.split_whitespace().eq(["0", "0", "4294967295"])
    });
    if own_namespace {
        return true;
    }
    !root && has_no_effective_caps()
}

/// Whether `/proc/self/status` reports an all-zero `CapEff` mask.
/// Fails closed if status cannot be read or parsed.
fn has_no_effective_caps() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .map(str::trim)
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b == b'0'))
}

pub fn is_root() -> bool {
    // SAFETY: only reads a number.
    unsafe { libc::geteuid() == 0 }
}
