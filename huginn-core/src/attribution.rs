//! Exe and package attribution for each hook's owners.
//!
//! Given a set of PIDs (from group C fdinfo observations or other sources),
//! determines the executable, its sha256, whether it has been deleted, whether
//! it was loaded from a memfd, and which package owns it.

use std::fmt::Write as _;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::model::{Flag, Hook, HookClass, KernelRef, Owner, SourceGroup, Verdict};

// ── exe discovery ──────────────────────────────────────────────────────────

/// Information about the executable of one process.
#[derive(Debug, Clone, Default)]
pub struct ExeInfo {
    /// Resolved exe path, or the raw symlink target on resolution failure.
    pub path: String,
    /// Lowercase hex sha256 of the binary on disk, if readable.
    pub sha256: Option<String>,
    /// True if the kernel appended " (deleted)" to the symlink target.
    pub deleted: bool,
    /// True if the path contains "memfd:" (anonymous executable).
    pub memfd: bool,
}

/// Read exe info for one PID from `/proc/<pid>/exe`.
pub fn exe_for_pid(pid: u32) -> Option<ExeInfo> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let raw = link.to_string_lossy().into_owned();

    let deleted = raw.ends_with(" (deleted)");
    let memfd = raw.contains("memfd:");
    let path = if deleted {
        raw[..raw.len() - " (deleted)".len()].to_string()
    } else {
        raw.clone()
    };

    // sha256 of the file the process runs, read through /proc/<pid>/exe:
    // reopening `path` by name would read whatever is at that path now (a
    // FIFO, /dev/zero, a host file a private mount namespace shadows), not
    // what is running. Skipped if deleted or memfd, as before.
    let sha256 = if !deleted && !memfd {
        sha256_file(&format!("/proc/{pid}/exe"))
    } else {
        None
    };

    Some(ExeInfo {
        path,
        sha256,
        deleted,
        memfd,
    })
}

/// A file's identity as far as its content goes: a file rewritten in place
/// or replaced changes its size, mtime or ctime (and a replacement its inode)
type FileKey = (u64, u64, u64, i64, i64, i64, i64);

/// Hashes are cached by [`FileKey`]: a census attributes every BPF program
/// to the processes holding it, and nearly all of them are held by one
/// process (the tool running huginn), so without the cache its executable,
/// tens of MB, was read and hashed several times per program on every scan.
const HASH_CACHE_MAX: usize = 4096;

/// Files larger than this are not hashed. No real executable comes near it;
/// a sparse or endless file would otherwise be read for as long as it lasts.
const HASH_MAX_BYTES: u64 = 1 << 30;

/// Open `path` for reading only if it is a regular file of at most
/// [`HASH_MAX_BYTES`]. Opened non-blocking, so a FIFO or a device returns at
/// once (and is then refused) instead of blocking the scan.
fn open_regular(path: &str) -> Option<(fs::File, fs::Metadata)> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()?;
    let m = file.metadata().ok()?;
    (m.file_type().is_file() && m.len() <= HASH_MAX_BYTES).then_some((file, m))
}

fn hash_cache() -> &'static Mutex<HashMap<FileKey, String>> {
    static CACHE: OnceLock<Mutex<HashMap<FileKey, String>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn sha256_file(path: &str) -> Option<String> {
    let (file, m) = open_regular(path)?;
    let key = (m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    if let Some(hex) = hash_cache().lock().ok().and_then(|c| c.get(&key).cloned()) {
        return Some(hex);
    }
    // Streamed: the whole binary in memory was most of the cost after the
    // hashing itself (page faults zeroing the buffer)
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    // Never past the size fstat gave: a file that grows while it is read
    // stops at that size
    let mut file = file.take(m.len());
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let result = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in result {
        write!(hex, "{b:02x}").ok();
    }
    if let Ok(mut cache) = hash_cache().lock() {
        if cache.len() >= HASH_CACHE_MAX {
            cache.clear();
        }
        cache.insert(key, hex.clone());
    }
    Some(hex)
}

// ── package attribution ────────────────────────────────────────────────────

/// Package lookups that replace huginn's own during a scan.
///
/// huginn asks the package manager about every loaded module and every
/// BPF holder's executable on each scan, one `modinfo` and one or two
/// `rpm`/`dpkg-query` processes apiece. A tool that scans every few
/// minutes (an EDR agent) can answer from a cache instead, or from a
/// package database huginn can't run (the host's, from a container).
/// [`pkg_for_module`] and [`pkg_for_exe`] themselves stay uncached, for
/// such a lookup to call.
pub struct PackageLookup {
    /// The package that installed the loaded kernel module of this name
    pub module: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
    /// The package that installed this file
    pub path: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
}

static LOOKUP: OnceLock<PackageLookup> = OnceLock::new();

/// Use `lookup` for every scan's package lookups from now on. Set once per
/// process; false if one was already set.
pub fn set_package_lookup(lookup: PackageLookup) -> bool {
    LOOKUP.set(lookup).is_ok()
}

/// The package of module `name`, as the scan looks it up
fn module_package(name: &str) -> Option<String> {
    match LOOKUP.get() {
        Some(l) => (l.module)(name),
        None => pkg_for_module(name),
    }
}

/// The package of the file `path`, as the scan looks it up
fn path_package(path: &str) -> Option<String> {
    match LOOKUP.get() {
        Some(l) => (l.path)(path),
        None => pkg_for_exe(path),
    }
}

/// Return the package that owns `path`, or None: `rpm -qf`, else
/// `dpkg-query -S`.
///
/// On a merged-/usr host `/lib`, `/bin` and `/sbin` are symlinks into
/// `/usr`, and the package database records only the spelling the package
/// shipped. Ubuntu's kernel packages ship `/usr/lib/modules/...` while
/// `modinfo` reports `/lib/modules/...`, so asking for the reported path
/// alone finds no owner. The other spelling is tried too, but only when
/// both name the same file, so a split-/usr host never borrows an owner.
pub fn pkg_for_exe(path: &str) -> Option<String> {
    path_spellings(path).iter().find_map(|p| pkg_for_path(p))
}

/// `path`, then its other merged-/usr spelling when that is the same file
fn path_spellings(path: &str) -> Vec<String> {
    let mut out = vec![path.to_string()];
    if let Some(alt) = usr_alias(path)
        && same_file(path, &alt)
    {
        out.push(alt);
    }
    out
}

/// The other spelling of `path` across the merged-/usr symlinks:
/// `/lib/x` <-> `/usr/lib/x`, and likewise for lib64, bin and sbin
fn usr_alias(path: &str) -> Option<String> {
    const DIRS: [&str; 4] = ["lib", "lib64", "bin", "sbin"];
    for d in DIRS {
        if let Some(rest) = path.strip_prefix(&format!("/usr/{d}/")) {
            return Some(format!("/{d}/{rest}"));
        }
        if let Some(rest) = path.strip_prefix(&format!("/{d}/")) {
            return Some(format!("/usr/{d}/{rest}"));
        }
    }
    None
}

fn same_file(a: &str, b: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

/// How long one package-manager query may run before it is killed
const TOOL_TIMEOUT: Duration = Duration::from_secs(10);

/// The first of `candidates` that exists: tools are run by absolute path,
/// never looked up in `PATH`
fn tool(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| fs::metadata(p).is_ok_and(|m| m.is_file()))
}

/// Run `program` with `args`, its stdout captured and stdin and stderr
/// closed, killing it if it runs longer than [`TOOL_TIMEOUT`]. None if it
/// could not start or was killed.
fn run_tool(program: &str, args: &[&str]) -> Option<Output> {
    run_tool_for(program, args, TOOL_TIMEOUT)
}

fn run_tool_for(program: &str, args: &[&str], timeout: Duration) -> Option<Output> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // Read stdout on a thread so a chatty child can't fill the pipe and
    // stall while we wait for it to exit
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stdout.read_to_end(&mut buf).ok();
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                child.kill().ok();
                child.wait().ok();
                return None;
            }
        }
    };
    let stdout = reader.join().ok()?;
    Some(Output { status, stdout, stderr: Vec::new() })
}

/// A path the package managers can be asked about: absolute, and with no
/// glob characters, which `dpkg-query -S` would expand
fn queryable_path(path: &str) -> bool {
    path.starts_with('/') && !path.contains(['*', '?', '[', '\\', '\n'])
}

/// The package the database records for exactly `path`
fn pkg_for_path(path: &str) -> Option<String> {
    if !queryable_path(path) {
        return None;
    }
    // A missing rpm binary must fall through to dpkg, not end the lookup.
    if let Some(rpm) = tool(&["/usr/bin/rpm", "/bin/rpm"])
        && let Some(out) = run_tool(rpm, &["-qf", "--queryformat", "%{NAME}", "--", path])
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() && !s.contains("not owned") {
            return Some(s);
        }
    }
    let dpkg = tool(&["/usr/bin/dpkg-query", "/bin/dpkg-query"])?;
    let out = run_tool(dpkg, &["-S", "--", path])?;
    if !out.status.success() {
        return None;
    }
    parse_dpkg_search(&String::from_utf8_lossy(&out.stdout))
}

/// The owning package from `dpkg-query -S` output: lines of
/// `pkg[:arch][, pkg2...]: /path`, plus `diversion by ...` lines to skip
fn parse_dpkg_search(out: &str) -> Option<String> {
    out.lines()
        .filter(|l| !l.starts_with("diversion "))
        .find_map(|l| l.split_once(": ").map(|(pkgs, _)| pkgs))
        .and_then(|pkgs| pkgs.split(", ").next())
        .map(|p| p.split(':').next().unwrap_or(p).trim().to_string())
        .filter(|p| !p.is_empty())
}

/// Return the package that owns a kernel module by name.
/// Looks up the module's on-disk path with `modinfo` first.
pub fn pkg_for_module(name: &str) -> Option<String> {
    if !module_name_ok(name) {
        return None;
    }
    let modinfo = tool(&["/usr/sbin/modinfo", "/sbin/modinfo", "/usr/bin/modinfo", "/bin/modinfo"])?;
    let out = run_tool(modinfo, &["-F", "filename", "--", name])?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() || path == "(builtin)" {
        return None;
    }
    pkg_for_exe(&path)
}

/// Why the loaded module `name` is not the file `modinfo` finds for that
/// name, if it isn't: loaded out of tree but the file is in-tree, loaded
/// unsigned but the file is signed, or a different `srcversion`. None when
/// nothing tells them apart, or there is nothing to compare.
fn module_file_mismatch(name: &str, out_of_tree: bool, unsigned: bool) -> Option<&'static str> {
    let loaded_src = fs::read_to_string(format!("/sys/module/{name}/srcversion"))
        .ok()
        .map(|s| s.trim().to_string());
    if !out_of_tree && !unsigned && loaded_src.is_none() {
        return None;
    }
    if !module_name_ok(name) {
        return None;
    }
    let modinfo = tool(&["/usr/sbin/modinfo", "/sbin/modinfo", "/usr/bin/modinfo", "/bin/modinfo"])?;
    let out = run_tool(modinfo, &["--", name])?;
    if !out.status.success() {
        return None;
    }
    let file = parse_modinfo(&String::from_utf8_lossy(&out.stdout));
    file_mismatch(&file, out_of_tree, unsigned, loaded_src.as_deref())
}

/// The fields of `modinfo <name>` output that say which build a file is
#[derive(Debug, Default, PartialEq)]
struct ModFile {
    intree: bool,
    signed: bool,
    srcversion: Option<String>,
}

fn parse_modinfo(out: &str) -> ModFile {
    let mut f = ModFile::default();
    for line in out.lines() {
        let Some((key, val)) = line.split_once(':') else { continue };
        let val = val.trim();
        match key.trim() {
            "intree" => f.intree = val == "Y",
            "signer" | "sig_id" | "sig_key" => f.signed = true,
            "srcversion" => f.srcversion = Some(val.to_string()),
            _ => {}
        }
    }
    f
}

fn file_mismatch(file: &ModFile, out_of_tree: bool, unsigned: bool, loaded_src: Option<&str>) -> Option<&'static str> {
    if out_of_tree && file.intree {
        return Some("loaded out of tree, but the packaged file is in-tree");
    }
    if unsigned && file.signed {
        return Some("loaded unsigned, but the packaged file is signed");
    }
    if let (Some(loaded), Some(on_disk)) = (loaded_src, file.srcversion.as_deref())
        && loaded != on_disk
    {
        return Some("srcversion differs from the packaged file's");
    }
    None
}

/// A loaded module's name as the kernel allows it: no path separator, and
/// nothing a tool would take for an option
fn module_name_ok(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && !name.contains(['/', '\0'])
}

// ── owner assembly ────────────────────────────────────────────────────────

/// Hook prop set when the owner's process runs in another mount namespace
/// than huginn: its executable's path names a file in that namespace, so
/// the package database huginn queries says nothing about it.
pub const HOLDER_MOUNT_NS: &str = "holder_mount_ns";
/// Hook prop set when the owner's process runs in another user namespace
/// than huginn: it holds none of huginn's privileges, and its namespaces,
/// paths and names are its own to choose.
pub const HOLDER_USER_NS: &str = "holder_user_ns";

/// Whether `pid` shares huginn's namespace of kind `ns` (`mnt`, `user`).
/// Unreadable counts as not shared.
fn shares_ns(pid: u32, ns: &str) -> bool {
    let id = |p: &str| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    match (id(&format!("/proc/{pid}/ns/{ns}")), id(&format!("/proc/self/ns/{ns}"))) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Build an `Owner` from a deduplicated list of PIDs.
/// Picks the first PID whose exe is readable as the canonical exe.
pub fn build_owner(pids: &[u32]) -> Owner {
    build_owner_ns(pids).0
}

/// [`build_owner`], and the namespace props for the canonical process
/// ([`HOLDER_MOUNT_NS`], [`HOLDER_USER_NS`]): empty when it shares both
/// of huginn's. The package is looked up only for an executable in
/// huginn's mount namespace.
fn build_owner_ns(pids: &[u32]) -> (Owner, Vec<(&'static str, &'static str)>) {
    let mut unique_pids = pids.to_vec();
    unique_pids.sort();
    unique_pids.dedup();

    let mut exe: Option<String> = None;
    let mut exe_sha256: Option<String> = None;
    let mut package: Option<String> = None;

    let mut ns = Vec::new();
    for &pid in &unique_pids {
        if let Some(info) = exe_for_pid(pid) {
            if exe.is_none() {
                if !shares_ns(pid, "user") {
                    ns.push((HOLDER_USER_NS, "other"));
                }
                if shares_ns(pid, "mnt") {
                    package = path_package(&info.path);
                } else {
                    ns.push((HOLDER_MOUNT_NS, "other"));
                }
                exe_sha256 = info.sha256.clone();
                exe = Some(info.path.clone());
            }
        }
    }

    let owner = Owner {
        pids: unique_pids,
        exe,
        exe_sha256,
        package,
        vendor: None,
    };
    (owner, ns)
}

fn set_ns_props(hook: &mut Hook, ns: Vec<(&'static str, &'static str)>) {
    for (k, v) in ns {
        hook.props.insert(k.into(), v.into());
    }
}

// ── hook attribution entry point ──────────────────────────────────────────

/// Attribute ownership and assign preliminary verdict and flags for one hook.
/// Called from `scan::scan` after the merge pass.
pub fn attribute_hook(hook: &mut Hook) {
    if attribute_code_modules(hook) {
        return;
    }
    match hook.class {
        HookClass::BpfProg | HookClass::BpfLink => attribute_bpf(hook),
        HookClass::KernelModule => attribute_module(hook),
        _ => {
            // Other classes: attempt cross-reference via any group-C observations
            // that may have been merged in (e.g. kprobe held as BPF perf_event fd).
            // If none, leave Unexplained for M3.
            let pids = pids_from_group_c(hook);
            if !pids.is_empty() {
                let (owner, ns) = build_owner_ns(&pids);
                set_ns_props(hook, ns);
                hook.verdict = pkg_verdict(&owner);
                hook.owner = Some(owner);
            }
        }
    }
}

fn attribute_bpf(hook: &mut Hook) {
    let pids = pids_from_group_c(hook);
    let pins = pins(hook);
    if !pins.is_empty() {
        hook.props.insert("pins".into(), serde_json::json!(pins));
    }

    if pids.is_empty() {
        // No live fd holder: orphaned, hidden via a group-A filter, or kept
        // by a bpffs pin, which someone made on purpose and names.
        if pins.is_empty() {
            hook.flags.push(Flag::Orphan);
        }
        hook.verdict = Verdict::Unexplained;
        return;
    }

    let (owner, ns) = build_owner_ns(&pids);
    set_ns_props(hook, ns);

    // Flags from exe provenance.
    for &pid in &owner.pids {
        if let Some(info) = exe_for_pid(pid) {
            if info.deleted && !hook.flags.contains(&Flag::DeletedExe) {
                hook.flags.push(Flag::DeletedExe);
            }
            if info.memfd && !hook.flags.contains(&Flag::MemfdExe) {
                hook.flags.push(Flag::MemfdExe);
            }
        }
    }

    for holder in foreign_map_holders(hook, &owner) {
        hook.flags.push(Flag::ForeignMapHolder(holder));
    }

    hook.verdict = pkg_verdict(&owner);
    hook.owner = Some(owner);
}

/// Holders of the program's maps (`proc_bpf_map_holders`) that aren't its
/// owner: a process not among the owner's, running neither the owner's
/// executable nor one from the owner's package. At most three, by map.
fn foreign_map_holders(hook: &Hook, owner: &Owner) -> Vec<String> {
    let mut out = Vec::new();
    for o in hook.observations.iter().filter(|o| o.source == "proc_bpf_map_holders") {
        let (Some(pid), Some(map)) = (o.raw["map_holder_pid"].as_u64(), o.raw["map_id"].as_u64())
        else {
            continue;
        };
        let pid = pid as u32;
        if owner.pids.contains(&pid) {
            continue;
        }
        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.display().to_string());
        if exe.is_some() && exe == owner.exe {
            continue;
        }
        if let (Some(e), Some(pkg)) = (&exe, &owner.package) {
            if path_package(e).as_ref() == Some(pkg) {
                continue;
            }
        }
        out.push(format!("map {map} is held by pid {pid} ({})", exe.as_deref().unwrap_or("?")));
    }
    out.sort();
    out.dedup();
    out.truncate(3);
    out
}

fn attribute_module(hook: &mut Hook) {
    let mod_name = match &hook.kernel_ref {
        KernelRef::Module(n) => n.clone(),
        _ => return,
    };

    // Taint flags come from the ProcModules observation raw data.
    let (out_of_tree, unsigned) = hook.observations.iter().fold((false, false), |acc, o| {
        let oot = acc.0 || o.raw["out_of_tree"].as_bool().unwrap_or(false);
        let uns = acc.1 || o.raw["unsigned"].as_bool().unwrap_or(false);
        (oot, uns)
    });

    if out_of_tree {
        hook.flags.push(Flag::OutOfTree);
    }
    if unsigned {
        hook.flags.push(Flag::UnsignedModule);
    }

    // A package's module is only this module if the loaded one is the file
    // the package installed: the kernel names a module after itself, so an
    // out-of-tree build can take the name of any packaged module
    let mut package = module_package(&mod_name);
    if package.is_some()
        && let Some(why) = module_file_mismatch(&mod_name, out_of_tree, unsigned)
    {
        hook.props.insert("module_file_mismatch".into(), why.into());
        package = None;
    }
    let owner = Owner {
        pids: Vec::new(),
        exe: None,
        exe_sha256: None,
        package: package.clone(),
        vendor: None,
    };
    hook.verdict = pkg_verdict(&owner);
    hook.owner = Some(owner);
}

/// An ftrace callback, netfilter hook function, kprobe handler, tracepoint probe,
/// LSM hook, notifier callback or livepatch that lives in a loadable module
/// belongs to that module. Code in the core kernel (kprobe, BPF, livepatch
/// dispatchers) and generated code say nothing about the owner, so they are left
/// alone, as are nft chains and BPF programs, whose rules come from elsewhere.
/// Returns false if no such code is in a module.
fn attribute_code_modules(hook: &mut Hook) -> bool {
    const GENERATED: &[&str] = &["bpf", "__builtin__ftrace", "__builtin__kprobes"];
    let from = |source: &str, field: &str| -> Vec<String> {
        hook.observations
            .iter()
            .filter(|o| o.source == source)
            .filter_map(|o| o.raw.pointer(field).and_then(|m| m.as_str()))
            .map(str::to_string)
            .collect()
    };
    let mut modules = match (&hook.class, &hook.kernel_ref) {
        (HookClass::Ftrace, _) => from("kmem_ftrace_ops", "/callback_ref/module"),
        (HookClass::Netfilter, KernelRef::Function(_)) => {
            let mut m = from("kmem_nf_hooks", "/hook_ref/module");
            m.extend(from("nfnetlink_hooks", "/module_name"));
            m
        }
        (HookClass::Kprobe, _) => [
            "/pre_handler_ref/module",
            "/post_handler_ref/module",
            "/handler_ref/module",
            "/entry_handler_ref/module",
        ]
        .iter()
        .flat_map(|f| from("kmem_kprobes", f))
        .collect(),
        (HookClass::Tracepoint, _) => from("kmem_tracepoints", "/probe_ref/module"),
        (HookClass::InlineHook, _) => from("kmem_text_entries", "/target_ref/module"),
        (HookClass::Uprobe, _) => hook
            .observations
            .iter()
            .filter(|o| o.source == "kmem_uprobes")
            .filter_map(|o| o.raw["consumers"].as_array())
            .flatten()
            .flat_map(|c| [&c["handler_ref"]["module"], &c["ret_handler_ref"]["module"]])
            .filter_map(|m| m.as_str())
            .map(str::to_string)
            .collect(),
        (HookClass::Notifier, _) => hook
            .observations
            .iter()
            .filter(|o| o.source == "kmem_notifiers")
            .filter_map(|o| o.raw["callbacks"].as_array())
            .flatten()
            .filter_map(|c| c["func_ref"]["module"].as_str())
            .map(str::to_string)
            .collect(),
        (HookClass::Lsm, _) => hook
            .observations
            .iter()
            .filter(|o| o.source == "kmem_lsm")
            .filter_map(|o| o.raw["slots"].as_array())
            .flatten()
            .flat_map(|s| [&s["func_ref"]["module"], &s["static_call_ref"]["module"]])
            .filter_map(|m| m.as_str())
            .map(str::to_string)
            .collect(),
        // A livepatch is its own module.
        (HookClass::Livepatch, KernelRef::Module(name)) => vec![name.clone()],
        _ => return false,
    };
    modules.retain(|m| !m.is_empty() && !GENERATED.contains(&m.as_str()));
    modules.sort();
    modules.dedup();
    if modules.is_empty() {
        return false;
    }
    let packages: Vec<Option<String>> = modules.iter().map(|m| module_package(m)).collect();
    let owner = Owner {
        pids: Vec::new(),
        exe: None,
        exe_sha256: None,
        // Every module must be packaged for the hook to be explained.
        package: packages
            .iter()
            .all(Option::is_some)
            .then(|| packages[0].clone())
            .flatten(),
        vendor: None,
    };
    hook.props
        .insert("callback_modules".into(), serde_json::json!(modules));
    hook.verdict = pkg_verdict(&owner);
    hook.owner = Some(owner);
    true
}

/// Collect PIDs from all group-C observations on this hook.
fn pids_from_group_c(hook: &Hook) -> Vec<u32> {
    hook.observations
        .iter()
        .filter(|o| o.group == SourceGroup::C)
        .flat_map(|o| o.raw["pid"].as_u64().map(|p| p as u32))
        .collect()
}

/// The bpffs paths this hook is pinned at, its own or (for a program) its
/// link's.
fn pins(hook: &Hook) -> Vec<String> {
    let mut pins: Vec<String> = hook
        .observations
        .iter()
        .filter_map(|o| o.raw["pin"].as_str().map(str::to_string))
        .collect();
    pins.sort();
    pins.dedup();
    pins
}

/// Assign a verdict based on whether we found a package owner.
/// Catalog upgrades Explained/Unexplained → Known (done in catalog.rs).
fn pkg_verdict(owner: &Owner) -> Verdict {
    if owner.package.is_some() {
        Verdict::Explained
    } else {
        Verdict::Unexplained
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scan_asks_the_package_lookup_it_was_given() {
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        // Other tests in this process get huginn's own lookups through it
        set_package_lookup(PackageLookup {
            module: Box::new(move |name| {
                seen.lock().unwrap().push(name.to_string());
                if name == "lookup_test_mod" { Some("linux-modules-test".into()) } else { pkg_for_module(name) }
            }),
            path: Box::new(pkg_for_exe),
        });
        assert!(!set_package_lookup(PackageLookup { module: Box::new(|_| None), path: Box::new(|_| None) }), "set once");
        let mut hook = Hook {
            id: "h0".into(),
            class: HookClass::KernelModule,
            kernel_ref: KernelRef::Module("lookup_test_mod".into()),
            attach_point: None,
            observations: vec![],
            owner: None,
            props: Default::default(),
            verdict: Verdict::Unexplained,
            flags: vec![],
        };
        attribute_hook(&mut hook);
        assert_eq!(hook.owner.and_then(|o| o.package).as_deref(), Some("linux-modules-test"));
        assert_eq!(hook.verdict, Verdict::Explained);
        assert!(asked.lock().unwrap().iter().any(|n| n == "lookup_test_mod"));
    }

    fn bpf_hook(raws: Vec<serde_json::Value>) -> Hook {
        Hook {
            id: "h0".into(),
            class: HookClass::BpfProg,
            kernel_ref: KernelRef::BpfProgTag("aabb".into()),
            attach_point: None,
            observations: raws
                .into_iter()
                .map(|raw| crate::model::Observation {
                    source: "bpffs_pins".into(),
                    group: SourceGroup::C,
                    raw,
                })
                .collect(),
            owner: None,
            props: Default::default(),
            verdict: Verdict::Unexplained,
            flags: vec![],
        }
    }

    #[test]
    fn a_pinned_program_is_not_orphan() {
        let mut h = bpf_hook(vec![
            serde_json::json!({ "pin": "/sys/fs/bpf/b" }),
            serde_json::json!({ "pin": "/sys/fs/bpf/a", "via_link": 3 }),
        ]);
        attribute_hook(&mut h);
        assert!(!h.flags.contains(&Flag::Orphan));
        assert_eq!(h.props["pins"], serde_json::json!(["/sys/fs/bpf/a", "/sys/fs/bpf/b"]));
        assert_eq!(h.verdict, Verdict::Unexplained);

        let mut h = bpf_hook(vec![]);
        attribute_hook(&mut h);
        assert!(h.flags.contains(&Flag::Orphan));
        assert!(!h.props.contains_key("pins"));
    }

    #[test]
    fn map_holders_other_than_the_owner_are_foreign() {
        let me = std::process::id();
        let exe = fs::read_link("/proc/self/exe").unwrap().display().to_string();
        let mut h = bpf_hook(vec![]);
        let holder = |pid: u32, map: u32| crate::model::Observation {
            source: "proc_bpf_map_holders".into(),
            group: SourceGroup::C,
            raw: serde_json::json!({ "map_holder_pid": pid, "map_id": map }),
        };
        h.observations = vec![holder(me, 5), holder(u32::MAX, 6)];
        let owner = Owner { pids: vec![me], exe: Some(exe.clone()), ..Default::default() };
        assert_eq!(foreign_map_holders(&h, &owner), vec![format!("map 6 is held by pid {} (?)", u32::MAX)]);
        // Another process running the owner's executable is not foreign
        let owner = Owner { pids: vec![1], exe: Some(exe), ..Default::default() };
        h.observations = vec![holder(me, 5)];
        assert!(foreign_map_holders(&h, &owner).is_empty());
    }

    #[test]
    fn usr_alias_maps_both_ways() {
        assert_eq!(
            usr_alias("/lib/modules/7.0.0/kernel/x.ko.zst").as_deref(),
            Some("/usr/lib/modules/7.0.0/kernel/x.ko.zst")
        );
        assert_eq!(
            usr_alias("/usr/lib/modules/7.0.0/kernel/x.ko").as_deref(),
            Some("/lib/modules/7.0.0/kernel/x.ko")
        );
        assert_eq!(usr_alias("/usr/sbin/sshd").as_deref(), Some("/sbin/sshd"));
        assert_eq!(
            usr_alias("/lib64/ld-linux-x86-64.so.2").as_deref(),
            Some("/usr/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(usr_alias("/libexec/x"), None);
        assert_eq!(usr_alias("/opt/x"), None);
        assert_eq!(usr_alias("/usr/share/x"), None);
    }

    #[test]
    fn alias_needs_the_same_file() {
        // Different files: no alias tried
        let s = path_spellings("/no/such/path");
        assert_eq!(s, vec!["/no/such/path".to_string()]);
    }

    #[test]
    fn parses_dpkg_search_output() {
        assert_eq!(parse_dpkg_search("linux-modules-7.0.0-44-generic: /usr/lib/modules/7.0.0-44-generic/kernel/x.ko.zst\n").as_deref(), Some("linux-modules-7.0.0-44-generic"));
        assert_eq!(
            parse_dpkg_search("libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\n").as_deref(),
            Some("libc6")
        );
        assert_eq!(parse_dpkg_search("diversion by dash from: /bin/sh\ndiversion by dash to: /bin/sh.distrib\ndash: /bin/sh\n").as_deref(), Some("dash"));
        assert_eq!(
            parse_dpkg_search("a, b: /usr/share/doc\n").as_deref(),
            Some("a")
        );
        assert_eq!(parse_dpkg_search(""), None);
    }

    #[test]
    fn sha256_is_hex_64_chars() {
        // Write a tmp file and hash it.
        let path = "/tmp/huginn_sha256_test";
        fs::write(path, b"hello world").unwrap();
        let h = sha256_file(path).unwrap();
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
        fs::remove_file(path).ok();
    }

    #[test]
    fn sha256_is_cached_until_the_file_changes() {
        let dir = std::env::temp_dir().join(format!("huginn_cache_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bin");
        let p = path.to_str().unwrap();
        fs::write(&path, b"hello world").unwrap();
        let first = sha256_file(p).unwrap();
        assert_eq!(first, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
        assert_eq!(sha256_file(p).unwrap(), first);
        // Rewritten: new size and ctime, so hashed again
        fs::write(&path, b"hello world, again").unwrap();
        assert_ne!(sha256_file(p).unwrap(), first);
        // Larger than the read buffer: the streamed hash covers all of it
        let big: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &big).unwrap();
        let want: String = Sha256::digest(&big).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(sha256_file(p).unwrap(), want);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hashing_refuses_what_is_not_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("huginn_fifo_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // A FIFO with no writer: a blocking open would hang here forever
        let t = Instant::now();
        assert_eq!(sha256_file(fifo.to_str().unwrap()), None);
        assert!(t.elapsed() < Duration::from_secs(1));
        // A character device that never ends
        assert_eq!(sha256_file("/dev/zero"), None);
        // A directory
        assert_eq!(sha256_file(dir.to_str().unwrap()), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hashing_refuses_files_over_the_cap() {
        let dir = std::env::temp_dir().join(format!("huginn_cap_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sparse");
        // Sparse: no disk is used, but a reader would get 1 GiB of zeros
        fs::File::create(&path).unwrap().set_len(HASH_MAX_BYTES + 1).unwrap();
        let t = Instant::now();
        assert_eq!(sha256_file(path.to_str().unwrap()), None);
        assert!(t.elapsed() < Duration::from_secs(1));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_tool_that_hangs_is_killed() {
        let sleep = tool(&["/usr/bin/sleep", "/bin/sleep"]).unwrap();
        let t = Instant::now();
        assert!(run_tool_for(sleep, &["30"], Duration::from_millis(200)).is_none());
        assert!(t.elapsed() < Duration::from_secs(5));
        let echo = tool(&["/usr/bin/echo", "/bin/echo"]).unwrap();
        let out = run_tool_for(echo, &["hi"], Duration::from_secs(5)).unwrap();
        assert_eq!(out.stdout, b"hi\n");
    }

    #[test]
    fn package_managers_are_asked_only_about_plain_paths() {
        assert!(queryable_path("/usr/bin/falco"));
        assert!(!queryable_path("usr/bin/falco"));
        assert!(!queryable_path("-/x"));
        assert!(!queryable_path("/usr/bin/*"));
        assert!(!queryable_path("/tmp/[a]"));
        assert!(module_name_ok("nf_tables"));
        assert!(!module_name_ok("--help"));
        assert!(!module_name_ok("../x"));
        assert!(!module_name_ok(""));
    }

    #[test]
    fn a_module_impersonating_a_packaged_one_is_told_apart() {
        let intree = parse_modinfo("filename:       /lib/modules/6.1/kernel/drivers/net/dummy.ko\nintree:         Y\nsrcversion:     ABC123\nsig_id:         PKCS#7\nsigner:         Debian Secure Boot CA\n");
        assert_eq!(intree, ModFile { intree: true, signed: true, srcversion: Some("ABC123".into()) });
        // An out-of-tree build named dummy
        assert!(file_mismatch(&intree, true, false, None).is_some());
        // An unsigned build of an in-tree module, on a kernel that signs them
        assert!(file_mismatch(&intree, false, true, None).is_some());
        assert!(file_mismatch(&intree, false, false, Some("DEF456")).is_some());
        // The packaged module itself
        assert_eq!(file_mismatch(&intree, false, false, Some("ABC123")), None);
        assert_eq!(file_mismatch(&intree, false, false, None), None);
        // A packaged out-of-tree module (akmod, DKMS from a package) stays
        // its package's
        let oot = parse_modinfo("filename: /lib/modules/6.1/extra/nvidia.ko\nsrcversion: X1\n");
        assert_eq!(file_mismatch(&oot, true, true, Some("X1")), None);
    }

    #[test]
    fn our_own_process_shares_our_namespaces() {
        assert!(shares_ns(std::process::id(), "mnt"));
        assert!(shares_ns(std::process::id(), "user"));
        assert!(!shares_ns(0, "mnt"));
        let (owner, ns) = build_owner_ns(&[std::process::id()]);
        assert!(ns.is_empty());
        assert!(owner.exe.is_some());
    }

    #[test]
    fn exe_for_self() {
        // /proc/self/exe resolves to our own test binary.
        let info = exe_for_pid(std::process::id()).unwrap();
        assert!(!info.path.is_empty());
        assert!(!info.deleted);
        assert!(!info.memfd);
        assert!(info.sha256.is_some());
    }

    #[test]
    fn exe_for_nonexistent_pid() {
        // PID 0 never has a /proc entry.
        assert!(exe_for_pid(0).is_none());
    }
}
