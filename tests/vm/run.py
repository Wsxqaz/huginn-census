#!/usr/bin/env python3
"""Run huginn end-to-end scenarios in disposable cloud-image VMs.

Each scenario boots a clean qemu/KVM guest on a throwaway disk, copies the
static huginn binary and the scenario files in over SSH, creates known hooks,
runs `huginn scan --json`, copies the report out and checks it against the
scenario's expect.json. Nothing touches the host kernel.

Usage:
    tests/vm/run.py                                  # every distro x scenario
    tests/vm/run.py -d debian12 -s bpf-held -s kprobe
    tests/vm/run.py --keep                           # keep disks for debugging
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "huginn-vmtest"
SSH_USER = "hgn"

DISTROS = {
    "debian12": {
        "url": "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
        "sums": "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS",
        "algo": "sha512",
        "packages": ["bpftool", "bpftrace", "python3", "gcc", "make"],
        # Run once in the golden image after packages; headers must match the booted kernel.
        "provision": "sudo apt-get install -y linux-headers-$(uname -r)",
        # Collector -> text its skip reason must contain for the skip to be expected.
        "allowed_skips": {"nfnetlink_hooks": "CONFIG_NETFILTER_NETLINK_HOOK not built"},
    },
    "fedora44": {
        "url": "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2",
        "sums": "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/Fedora-Cloud-44-1.7-x86_64-CHECKSUM",
        "algo": "sha256",
        "packages": ["bpftool", "bpftrace", "nftables", "python3", "gcc", "make"],
        "provision": "sudo dnf install -y kernel-devel-$(uname -r)",
        "allowed_skips": {"nfnetlink_hooks": "nfnetlink_hook module not loaded"},
    },
    # Stock Ubuntu builds the BPF LSM in but leaves it out of lsm=. Only the
    # scenarios listed run here so far.
    "ubuntu2404": {
        "url": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
        "sums": "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS",
        "algo": "sha256",
        "packages": ["bpftrace", "python3", "gcc", "make", "linux-tools-common"],
        "provision": "sudo apt-get install -y linux-headers-$(uname -r) linux-tools-$(uname -r)",
        "allowed_skips": {"nfnetlink_hooks": "nfnetlink_hook module not loaded"},
        "scenarios": ["clean-boot", "lsm-bpf"],
    },
}

# Every collector that should run as root on a stock distro kernel.
CORE_COLLECTORS = [
    "proc_modules",
    "bpf_prog_idr",
    "bpf_kallsyms",
    "bpf_link_idr",
    "proc_bpf_fdinfo",
    "proc_perf_events",
    "bpf_cgroup_attach",
    "bpffs_pins",
    "proc_bpf_map_holders",
    "proc_fanotify",
    "nfnetlink_hooks",
    "tracefs_enabled_functions",
    "tracefs_dynamic_events",
    "tracefs_kprobes_list",
    "sys_module",
    "kmem_module_list",
    "kmem_mod_tree",
    "kmem_socket_filters",
    "kmem_ftrace_ops",
    "kmem_nf_hooks",
    "kmem_kprobes",
    "kmem_uprobes",
    "sys_livepatch",
    "kmem_livepatch",
    "kmem_tracepoints",
    "kmem_lsm",
    "kmem_notifiers",
    "kmem_text_entries",
]


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd, **kw) -> subprocess.CompletedProcess:
    kw.setdefault("check", True)
    return subprocess.run([str(c) for c in cmd], **kw)


# ── host-side build ─────────────────────────────────────────────────────────


def build_stage(stage: Path) -> None:
    """Build everything that gets copied into the guest into `stage`."""
    # HUGINN_PREBUILT: a binary built beforehand, so a run started under a VM
    # slot doesn't hold the slot while cargo waits for the build lock
    prebuilt = os.environ.get("HUGINN_PREBUILT")
    if not prebuilt:
        log("building static huginn (musl)")
        run(["cargo", "build", "--release", "--quiet", "--target", "x86_64-unknown-linux-musl",
             "-p", "huginn-cli"], cwd=REPO)
    stage.mkdir(parents=True)
    shutil.copy2(prebuilt or REPO / "target/x86_64-unknown-linux-musl/release/huginn", stage / "huginn")

    bpf_out = stage / "bpf"
    bpf_out.mkdir()
    for src in sorted((HERE / "fixtures/bpf").glob("*.bpf.c")):
        obj = bpf_out / (src.name[: -len(".c")] + ".o")
        run(["clang", "-O2", "-g", "-target", "bpf", "-c", src, "-o", obj])
    shutil.copytree(HERE / "fixtures/bin", stage / "bin")
    # Kernel modules are built in the guest, against its own headers.
    shutil.copytree(HERE / "fixtures/kmod", stage / "kmod")


# ── images ──────────────────────────────────────────────────────────────────


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def expected_digest(distro: dict) -> str:
    name = distro["url"].rsplit("/", 1)[1]
    text = fetch(distro["sums"]).decode()
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64,128})\s+\*?(\S+)", line.strip())  # Debian style
        if m and m.group(2) == name:
            return m.group(1)
        m = re.fullmatch(r"SHA256 \((\S+)\) = ([0-9a-f]{64})", line.strip())  # Fedora style
        if m and m.group(1) == name:
            return m.group(2)
    raise RuntimeError(f"{name} not listed in {distro['sums']}")


def base_image(name: str) -> Path:
    distro = DISTROS[name]
    path = CACHE / "images" / distro["url"].rsplit("/", 1)[1]
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    want = expected_digest(distro)
    part = path.with_suffix(".part")
    log(f"{name}: downloading {distro['url']}")
    h = hashlib.new(distro["algo"])
    with urllib.request.urlopen(distro["url"], timeout=60) as r, open(part, "wb") as f:
        while chunk := r.read(1 << 20):
            h.update(chunk)
            f.write(chunk)
    if h.hexdigest() != want:
        part.unlink()
        raise RuntimeError(f"{name}: checksum mismatch for {path.name}")
    part.chmod(0o444)
    part.rename(path)
    log(f"{name}: image verified ({distro['algo']})")
    return path


# ── guest plumbing ──────────────────────────────────────────────────────────


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_seed(workdir: Path, pubkey: str, packages: list[str]) -> Path:
    user_data = {
        "users": [{
            "name": SSH_USER,
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
            "shell": "/bin/bash",
            "ssh_authorized_keys": [pubkey],
        }],
        "ssh_pwauth": False,
        "package_update": bool(packages),
        "packages": packages,
    }
    seed_dir = workdir / "seed"
    seed_dir.mkdir()
    # cloud-init accepts JSON as YAML, which saves a YAML dependency.
    (seed_dir / "user-data").write_text("#cloud-config\n" + json.dumps(user_data, indent=1))
    (seed_dir / "meta-data").write_text(
        json.dumps({"instance-id": f"hgn-{os.urandom(6).hex()}", "local-hostname": "hgn"}))
    iso = workdir / "seed.iso"
    run(["genisoimage", "-quiet", "-output", iso, "-volid", "cidata", "-joliet", "-rock",
         seed_dir / "user-data", seed_dir / "meta-data"])
    return iso


class Guest:
    """One qemu guest on a throwaway disk, reachable over forwarded SSH."""

    def __init__(self, workdir: Path, backing: Path, packages: list[str], disk_size: str | None = None):
        self.workdir = workdir
        self.key = workdir / "id_ed25519"
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "hgn-vmtest", "-f", self.key])
        self.disk = workdir / "disk.qcow2"
        run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", backing, "-F", "qcow2", self.disk]
            + ([disk_size] if disk_size else []))
        seed = make_seed(workdir, (workdir / "id_ed25519.pub").read_text().strip(), packages)
        self.port = free_port()
        self.console = workdir / "console.log"
        self.proc = subprocess.Popen(
            ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
             "-smp", "2", "-m", "2048", "-display", "none", "-monitor", "none",
             "-serial", f"file:{self.console}",
             "-drive", f"if=virtio,file={self.disk},format=qcow2",
             "-drive", f"if=virtio,file={seed},format=raw,readonly=on",
             "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{self.port}-:22",
             "-device", "virtio-net-pci,netdev=n0"],
            stdout=open(workdir / "qemu.log", "wb"), stderr=subprocess.STDOUT)

    def _ssh_base(self) -> list[str]:
        return ["-i", str(self.key), "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                "-o", "ConnectTimeout=5", "-o", "BatchMode=yes"]

    def ssh(self, command: str, check: bool = True, timeout: int = 600) -> subprocess.CompletedProcess:
        return run(["ssh", *self._ssh_base(), "-p", str(self.port), f"{SSH_USER}@127.0.0.1", command],
                   check=check, capture_output=True, text=True, timeout=timeout)

    def put(self, src: Path, dst: str) -> None:
        run(["scp", *self._ssh_base(), "-P", str(self.port), "-r", "-q", src,
             f"{SSH_USER}@127.0.0.1:{dst}"], capture_output=True)

    def get(self, src: str, dst: Path) -> None:
        run(["scp", *self._ssh_base(), "-P", str(self.port), "-q",
             f"{SSH_USER}@127.0.0.1:{src}", dst], capture_output=True)

    def wait_ready(self, timeout: int = 900) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"qemu exited early, see {self.workdir / 'qemu.log'}")
            try:
                if self.ssh("true", check=False, timeout=20).returncode == 0:
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(2)
        else:
            raise RuntimeError(f"no SSH after {timeout}s, see {self.console}")
        r = self.ssh("cloud-init status --wait --long", check=False, timeout=timeout)
        if "status: done" not in r.stdout:
            raise RuntimeError(f"cloud-init did not finish cleanly:\n{r.stdout}{r.stderr}")

    def shutdown(self) -> None:
        if self.proc.poll() is None:
            try:
                self.ssh("sudo systemctl poweroff", check=False, timeout=20)
            except subprocess.TimeoutExpired:
                pass
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


# Forget the provisioning instance so each scenario boot runs cloud-init fresh with its
# own key. The machine-id is blanked, not deleted: Debian 12's systemd-networkd cannot
# start DHCP without the file, and `cloud-init clean --machine-id` removes it there.
GOLDEN_RESET = (
    "sudo cloud-init clean --logs && sudo truncate -s 0 /etc/machine-id && "
    f"sudo rm -f /home/{SSH_USER}/.ssh/authorized_keys"
)


def golden_image(name: str) -> Path:
    """Base image plus test tooling, provisioned once and then only used read-only."""
    distro = DISTROS[name]
    recipe = json.dumps([distro["url"], distro["packages"], distro["provision"], GOLDEN_RESET])
    tag = hashlib.sha256(recipe.encode()).hexdigest()[:10]
    path = CACHE / "golden" / f"{name}-{tag}.qcow2"
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    base = base_image(name)
    log(f"{name}: provisioning golden image ({', '.join(distro['packages'])})")
    with tempfile.TemporaryDirectory(prefix="hgn-golden-") as tmp:
        guest = Guest(Path(tmp), base, distro["packages"], disk_size="10G")
        try:
            guest.wait_ready()
            guest.ssh(distro["provision"])
            guest.ssh(GOLDEN_RESET)
        finally:
            guest.shutdown()
        run(["qemu-img", "convert", "-q", "-O", "qcow2", guest.disk, path.with_suffix(".tmp")])
    path.with_suffix(".tmp").chmod(0o444)
    path.with_suffix(".tmp").rename(path)
    for stale in path.parent.glob(f"{name}-*.qcow2"):
        if stale != path:
            stale.unlink()
    log(f"{name}: golden image ready")
    return path


# ── expectations ────────────────────────────────────────────────────────────


def hook_matches(hook: dict, match: dict) -> bool:
    if "class" in match and hook["class"] != match["class"]:
        return False
    ref = hook["kernel_ref"]
    if "ref_kind" in match and ref["kind"] != match["ref_kind"]:
        return False
    if "ref_value" in match and ref.get("value") != match["ref_value"]:
        return False
    for key, want in match.get("raw", {}).items():
        if not any(o["raw"].get(key) == want for o in hook["observations"]):
            return False
    if "owner_exe_contains" in match:
        exe = (hook.get("owner") or {}).get("exe") or ""
        if match["owner_exe_contains"] not in exe:
            return False
    return True


def hook_problems(hook: dict, expect: dict) -> list[str]:
    groups = {o["group"] for o in hook["observations"]}
    sources = {o["source"] for o in hook["observations"]}
    flags = {f["flag"] for f in hook["flags"]}
    owner = hook.get("owner") or {}
    probs = []
    for g in expect.get("groups_include", []):
        if g not in groups:
            probs.append(f"not seen by group {g} (groups: {sorted(groups)})")
    for g in expect.get("groups_exclude", []):
        if g in groups:
            probs.append(f"unexpectedly seen by group {g}")
    for want in expect.get("observations_include", []):
        if not any(all(o["raw"].get(k) == v for k, v in want.items()) for o in hook["observations"]):
            probs.append(f"no observation with {want}")
    for unwanted in expect.get("observations_exclude", []):
        if any(all(o["raw"].get(k) == v for k, v in unwanted.items()) for o in hook["observations"]):
            probs.append(f"has an observation with {unwanted}")
    for s in expect.get("sources_include", []):
        if s not in sources:
            probs.append(f"not seen by {s} (sources: {sorted(sources)})")
    for s in expect.get("sources_exclude", []):
        if s in sources:
            probs.append(f"unexpectedly seen by {s}")
    if "verdict_in" in expect and hook["verdict"] not in expect["verdict_in"]:
        why = hook.get("props", {}).get("inconsistency")
        probs.append(f"verdict {hook['verdict']}, wanted one of {expect['verdict_in']}"
                     + (f" ({why})" if why else ""))
    for f in expect.get("flags_include", []):
        if f not in flags:
            probs.append(f"missing flag {f} (flags: {sorted(flags)})")
    for f in expect.get("flags_exclude", []):
        if f in flags:
            probs.append(f"unexpected flag {f}")
    if "owner_exe_contains" in expect and expect["owner_exe_contains"] not in (owner.get("exe") or ""):
        probs.append(f"owner exe {owner.get('exe')!r} lacks {expect['owner_exe_contains']!r}")
    if expect.get("owner_package") and not owner.get("package"):
        probs.append("no owning package found")
    return probs


def check_report(report: dict, expect: dict, allowed_skips: dict[str, str], distro: str) -> list[str]:
    failures = []
    skipped = {s["collector"]: s["reason"] for s in report["skipped"] if not s.get("partial")}
    for name, reason in skipped.items():
        if reason.startswith("failed:"):
            failures.append(f"collector {name} failed: {reason}")
    for name in expect.get("require_collectors", CORE_COLLECTORS):
        if name in skipped and not skipped[name].startswith("failed:"):
            if name in allowed_skips and allowed_skips[name] in skipped[name]:
                continue
            failures.append(f"collector {name} skipped: {skipped[name]}")
    allowed_gaps = expect.get("allow_gaps", [])
    for s in report["skipped"]:
        if s.get("partial") and not any(a in s["reason"] for a in allowed_gaps):
            failures.append(f"collector {s['collector']} partial: {s['reason']}")
    for v in expect.get("forbid_verdicts", ["inconsistent"]):
        for h in report["hooks"]:
            if h["verdict"] == v:
                failures.append(f"{h['id']} {h['class']} {h['kernel_ref']} has verdict {v}")
    for want in expect.get("hooks", []):
        if distro not in want.get("only_distros", [distro]):
            continue
        candidates = [h for h in report["hooks"] if hook_matches(h, want["match"])]
        if not candidates:
            failures.append(f"{want['desc']}: no hook matches {want['match']}")
            continue
        results = [hook_problems(h, want.get("expect", {})) for h in candidates]
        if all(results):
            detail = "; ".join(f"{h['id']}: {', '.join(p)}" for h, p in zip(candidates, results))
            failures.append(f"{want['desc']}: {detail}")
    return failures


# ── scenario execution ──────────────────────────────────────────────────────


def run_scenario(distro: str, scenario: str, stage: Path, outdir: Path, keep: bool) -> tuple[str, list[str]]:
    label = f"{distro}/{scenario}"
    out = outdir / f"{distro}-{scenario}"
    out.mkdir(parents=True)
    expect = json.loads((HERE / "scenarios" / scenario / "expect.json").read_text())
    guest = Guest(out, golden_image(distro), packages=[])
    try:
        guest.wait_ready(timeout=300)
        guest.put(stage, "/tmp/stage")
        guest.put(HERE / "scenarios" / scenario, "/tmp/stage/scenario")
        guest.ssh("sudo rm -rf /opt/huginn-test && sudo mv /tmp/stage /opt/huginn-test && "
                  "sudo chown -R root:root /opt/huginn-test")
        setup = guest.ssh("cd /opt/huginn-test && sudo bash -eux scenario/setup.sh 2>&1",
                          check=False)
        (out / "setup.log").write_text(setup.stdout + setup.stderr)
        if setup.returncode != 0:
            return label, [f"setup.sh exited {setup.returncode}, see {out / 'setup.log'}"]
        mods = "cut -d' ' -f1 /proc/modules | sort"
        guest.ssh(f"{mods} > /tmp/mods.before")
        scan = guest.ssh("sudo /opt/huginn-test/huginn scan --json > /tmp/report.json", check=False)
        if scan.returncode != 0:
            return label, [f"huginn scan exited {scan.returncode}: {scan.stderr.strip()}"]
        guest.ssh("sudo /opt/huginn-test/huginn scan > /tmp/summary.txt; "
                  "sudo dmesg > /tmp/dmesg.txt; uname -r > /tmp/kernel.txt", check=False)
        # huginn is read-only: a scan must never cause the kernel to load a module.
        loaded = guest.ssh(f"{mods} | comm -13 /tmp/mods.before -").stdout.split()
        for name in ("report.json", "summary.txt", "dmesg.txt", "kernel.txt"):
            guest.get(f"/tmp/{name}", out / name)
        report = json.loads((out / "report.json").read_text())
        failures = check_report(report, expect, DISTROS[distro].get("allowed_skips", {}), distro)
        if loaded:
            failures.append(f"scan loaded kernel modules: {', '.join(loaded)}")
        return label, failures
    except Exception as e:
        return label, [f"harness error: {e}"]
    finally:
        guest.shutdown()
        if not keep:
            guest.disk.unlink(missing_ok=True)


def main() -> int:
    scenarios_all = sorted(p.name for p in (HERE / "scenarios").iterdir() if p.is_dir())
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-d", "--distro", action="append", choices=sorted(DISTROS))
    ap.add_argument("-s", "--scenario", action="append", choices=scenarios_all)
    ap.add_argument("-j", "--jobs", type=int, default=4)
    ap.add_argument("--keep", action="store_true", help="keep guest disks under the output dir")
    args = ap.parse_args()
    distros = args.distro or sorted(DISTROS)
    scenarios = args.scenario or scenarios_all

    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        sys.exit("/dev/kvm is not accessible")

    outdir = HERE / "out" / time.strftime("%Y%m%d-%H%M%S")
    stage = outdir / "stage"
    build_stage(stage)
    for d in distros:  # sequential: downloads and provisioning share bandwidth and disk
        golden_image(d)

    def wanted(distro: str, scenario: str) -> bool:
        only = json.loads((HERE / "scenarios" / scenario / "expect.json").read_text()).get("only_distros")
        listed = DISTROS[distro].get("scenarios")
        return (only is None or distro in only) and (listed is None or scenario in listed)

    jobs = [(d, s) for d in distros for s in scenarios if wanted(d, s)]
    log(f"running {len(jobs)} scenario(s), {args.jobs} at a time; output in {outdir}")
    results = {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        futures = [pool.submit(run_scenario, d, s, stage, outdir, args.keep) for d, s in jobs]
        for fut in concurrent.futures.as_completed(futures):
            label, failures = fut.result()
            results[label] = failures
            log(f"{'PASS' if not failures else 'FAIL'} {label}")
            for f in failures:
                log(f"    {f}")

    failed = sorted(k for k, v in results.items() if v)
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    for k in failed:
        print(f"  FAIL {k}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
