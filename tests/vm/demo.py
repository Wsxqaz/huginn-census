#!/usr/bin/env python3
"""Record asciinema demos of huginn catching each planted hook.

For every detection scenario this boots the same disposable VM the test suite
uses (reusing run.py's Guest), runs the scenario's setup.sh to plant the hooks,
then tells the story in three beats:

  1. the stock tool that *should* list the hook is blind to it;
  2. `huginn scan` flags it (filtered to the Inconsistent lines, not the whole
     census);
  3. `huginn explain` names the reason and the sources that disagree.

Each demo is written as an asciinema v2 .cast under tests/vm/demo/, with the
flagged lines and the reason highlighted. If `agg` is on PATH, each .cast is
also rendered to a .gif.

A demo can also pick the scan lines to show (`show`, a substring; default
"Inconsistent"), and with `--baseline BINARY` show what an older huginn
reports for the same hooks first (`baseline_show`), for a before-and-after.
With `--mp4`, each GIF is also encoded as an H.264 MP4 master.

Usage:
    tests/vm/demo.py                 # every detection scenario
    tests/vm/demo.py -s kmod-hidden  # one scenario
    tests/vm/demo.py --no-gif
    tests/vm/demo.py -s lsm-bpf --baseline /path/to/old/huginn --mp4
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import run  # the test harness: Guest, golden_image, build_stage, HERE

OUT = run.HERE / "demo"

# Each demo: the distro to record on, a caption, the stock commands that are
# blind to the planted hook (shown with their real output), and a substring
# that picks which Inconsistent hook to `explain`.
DEMOS = {
    "kmod-hidden": {
        "distro": "fedora44",
        "caption": "A module unlinks itself from the module list, then hooks everything",
        "blind": [
            ("lsmod can't see the module", "lsmod | grep hgn_hook || echo '(not in lsmod)'"),
            ("but sysfs still has it", "ls -d /sys/module/hgn_hook"),
        ],
        "focus": "KernelModule",
    },
    "ftrace-hidden": {
        "distro": "fedora44",
        "caption": "An ftrace hook spliced out of ftrace_ops_list, site left patched",
        "blind": [
            ("the call site is still patched...", "grep -m1 '^do_unlinkat ' /sys/kernel/tracing/enabled_functions"),
        ],
        "focus": 'Ftrace Function("do_unlinkat")',
    },
    "kprobe-hidden": {
        "distro": "fedora44",
        "caption": "A kprobe suppressed from kprobes/list but kept in kprobe_table",
        "blind": [
            ("kprobes/list dropped it", "grep vfs_rmdir /sys/kernel/debug/kprobes/list || echo '(not listed)'"),
            ("but dynamic_events still has it", "grep vfs_rmdir /sys/kernel/tracing/dynamic_events"),
        ],
        "focus": 'Kprobe Function("vfs_rmdir")',
    },
    "nf-hidden": {
        "distro": "fedora44",
        "caption": "A netfilter hook dropped from the nfnetlink dump",
        "blind": [
            ("nftables has no such rule", "nft list ruleset | grep -i hgn || echo '(nothing in nftables)'"),
        ],
        "focus": "hgn_nf_hook",
    },
    "nf-patch": {
        "distro": "fedora44",
        "caption": "A netfilter hook entry rewritten in place, differing from its ops",
        "blind": [
            ("nftables has no such rule", "nft list ruleset | grep -i hgn || echo '(nothing in nftables)'"),
        ],
        "focus": "hgn_nf_orig",
    },
    "bpf-hidden": {
        "distro": "fedora44",
        "caption": "A held bpf prog removed from prog_idr but still in kallsyms",
        "blind": [
            ("bpftool lists no such program", "bpftool prog list | grep hgn_sockf || echo '(not in bpftool)'"),
            ("but the JIT'd code is in kallsyms", "grep -om1 'bpf_prog_[0-9a-f]*_hgn_sockf' /proc/kallsyms"),
        ],
        "focus": "BpfProg",
    },
    "lsm": {
        "distro": "fedora44",
        "caption": "A free LSM static-call slot taken and turned on",
        "blind": [
            ("the active LSM list looks normal", "cat /sys/kernel/security/lsm"),
        ],
        "focus": "lsm:unclaimed",
    },
    "tracepoint": {
        "distro": "fedora44",
        "caption": "A tracepoint's static call redirected with no probe to back it",
        "blind": [
            ("tracefs shows the tracepoint off", "cat /sys/kernel/tracing/events/sched/sched_kthread_stop_ret/enable"),
        ],
        "focus": "sched_kthread_stop_ret",
    },
    "livepatch-hidden": {
        "distro": "fedora44",
        "caption": "A livepatch that deleted its sysfs entry but stays applied",
        "blind": [
            ("sysfs shows no livepatch", "ls /sys/kernel/livepatch/ 2>/dev/null | grep . || echo '(empty)'"),
        ],
        "focus": "Livepatch",
    },
    "lsm-bpf": {
        "distro": "ubuntu2404",
        "caption": "A BPF LSM program on a kernel with the BPF LSM built in but not switched on",
        "blind": [
            ("bpftool says the program is attached", "bpftool link show | grep -A1 lsm_mac"),
            ("and ftrace has its trampoline patched in", "grep bpf_lsm_file_open /sys/kernel/tracing/enabled_functions"),
            ("but bpf isn't an active LSM, so nothing calls it", "cat /sys/kernel/security/lsm; echo"),
        ],
        "baseline_caption": "huginn before this change: attached, patched, no warning",
        "baseline_show": ["BpfLink", "hgn_lsm"],
        "show": ["warning:", "Unreachable"],
        "flag": "Unreachable",
        "focus": "BpfLink",
    },
    "cgroup-attach": {
        "distro": "fedora44",
        "caption": "Cgroup filters no process holds: systemd's, and one attached with no link",
        "blind": [
            ("a filter is attached to /hgn", "bpftool cgroup show /sys/fs/cgroup/hgn"),
            ("no process holds it and no pin keeps it",
             "bpftool prog show name hgn_cgskb | grep -E 'pids|pinned' || echo '(no holder, no pin)'"),
        ],
        "baseline_caption": "huginn before this change: an orphan, and nothing says where it's attached",
        "baseline_show": ["Orphan"],
        "baseline_explain": True,
        "show": ["Orphan"],
        "now_caption": "huginn now reads each cgroup's attachments: the same orphan, with the cgroup it filters",
        "focus_name": "hgn_cgskb",
        "focus": "BpfProg",
    },
    "uprobe": {
        "distro": "fedora44",
        "caption": "Uprobes reading TLS plaintext, and one a library upgrade left behind",
        "blind": [
            ("bpftool shows programs on uprobes, not what they read",
             "bpftool perf | grep uprobe"),
            ("the copy of libssl was replaced; nothing says its probe is dead",
             "ls -li /opt/hgn/"),
        ],
        "baseline_caption": "huginn before this change: uprobes by path, with nothing on what they read or which are dead",
        "baseline_show": ["Uprobe"],
        "show": ["Uprobe", "uprobes on", "tls_plaintext"],
        "now_caption": "huginn now reads the kernel's uprobe table, names each probed function, and flags probes nothing can hit",
        "flag": "Unreachable",
        "focus": "Unreachable",
    },
    "cgroup-shadow": {
        "distro": "fedora44",
        "caption": "A cgroup guard replaced by an override below it, still attached",
        "blind": [
            ("bpftool says the guard is attached", "bpftool cgroup show /sys/fs/cgroup/hgn-guard"),
            ("but in escape/ only the override runs",
             "bpftool cgroup show /sys/fs/cgroup/hgn-guard/escape effective"),
        ],
        "baseline_caption": "huginn before this change: the guard looks fine",
        "baseline_show": ["BpfProg"],
        "show": ["Shadowed"],
        "now_caption": "huginn now checks what runs for the processes each cgroup program covers",
        "flag": "Shadowed",
        "focus": "Shadowed",
    },
    "catalog-impostor": {
        "distro": "fedora44",
        "caption": "Hooks dressed up as systemd's and as a packaged driver's",
        "blind_caption": "what ties them to systemd and to a package: only names they chose",
        "blind": [
            ("a socket filter named like systemd's...", "bpftool prog show name systemd_fake | head -1"),
            ("...held by a copy of python at /tmp/tc", "readlink /proc/$(cat /run/hgn_hold.pid)/exe"),
            ("an out-of-tree module calls itself dummy...", "grep '^dummy ' /proc/modules"),
            ("...so a lookup by name finds the packaged driver", "modinfo -F filename dummy"),
        ],
        "baseline_caption": "huginn before this change: Known as systemd's, Explained by the kernel package",
        "baseline_show": ["691ef55febf78432", 'Module("dummy")'],
        "baseline_explain": True,
        "show": ["691ef55febf78432", 'Module("dummy")', "bpftrace"],
        "now_caption": "huginn now: both Unexplained, while bpftrace, run from its package, stays Known",
        "focus_name": "systemd_fake",
        "focus": "BpfProg",
    },
    "inline-hook": {
        "distro": "fedora44",
        "caption": "An inline jmp written directly into security_socket_connect — no hook API used",
        "before": [
            ("IPv4 connect works fine — no hook yet",
             "python3 -c \"import socket,errno,os; s=socket.socket(); e=s.connect_ex(('127.0.0.1',65432)); print(errno.errorcode.get(e,str(e)),'-',os.strerror(e))\""),
        ],
        "blind": [
            ("same connect now returns EPERM — hook is live",
             "python3 -c \"import socket,errno,os; s=socket.socket(); e=s.connect_ex(('127.0.0.1',65432)); print(errno.errorcode.get(e,str(e)),'-',os.strerror(e))\""),
            ("dmesg shows the entry bytes were patched", "dmesg | grep hgn_inline | tail -1"),
            ("but ftrace has no entry for it", "grep security_socket_connect /sys/kernel/tracing/enabled_functions || echo '(no ftrace entry)'"),
            ("and kprobes/list has nothing on it", "grep security_socket_connect /sys/kernel/debug/kprobes/list || echo '(no kprobe)'"),
        ],
        "focus": "security_socket_connect",
    },
}

# Commands worth showing as the "planting" step; the rest of setup.sh is build
# noise and assertions.
PLANT_VERBS = ("insmod", "modprobe", "nft", "bpftool", "echo", "setsid", "mkdir", "rm", "systemd-run", "cp", "lib=$(ldconfig")

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
RED = "\x1b[1;31m"
DIM = "\x1b[2m"
GREEN = "\x1b[1;32m"
CYAN = "\x1b[36m"
YELLOW = "\x1b[1;33m"


class Cast:
    """Builds an asciinema v2 recording programmatically."""

    def __init__(self, width: int = 94, height: int = 30):
        self.w, self.h = width, height
        self.t = 0.0
        self.events: list = []

    def _emit(self, text: str) -> None:
        self.events.append([round(self.t, 3), "o", text])

    def pause(self, dt: float) -> None:
        self.t += dt

    def prompt(self) -> None:
        self._emit(f"{GREEN}hgn{RESET}:{CYAN}~{RESET}$ ")

    def typed(self, command: str, cps: float = 34.0) -> None:
        for ch in command:
            self._emit(ch)
            self.t += 1.0 / cps
        self.pause(0.25)
        self._emit("\r\n")

    def line(self, text: str = "", dt: float = 0.0) -> None:
        self._emit(text + "\r\n")
        self.t += dt

    def output(self, text: str, dt: float = 0.05) -> None:
        for ln in text.splitlines():
            self._emit(ln + "\r\n")
            self.t += dt

    def write(self, path: Path) -> None:
        header = {
            "version": 2,
            "width": self.w,
            "height": self.h,
            "timestamp": int(time.time()),
            "idle_time_limit": 1.2,
            "env": {"TERM": "xterm-256color", "SHELL": "/bin/bash"},
        }
        with path.open("w") as f:
            f.write(json.dumps(header) + "\n")
            for ev in self.events:
                f.write(json.dumps(ev) + "\n")


def plant_commands(scenario: str) -> list[str]:
    text = (run.HERE / "scenarios" / scenario / "setup.sh").read_text()
    cmds = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.split()[0] in PLANT_VERBS:
            cmds.append(line.rstrip(" &"))
    return cmds


def color_scan(lines: list[str]) -> str:
    out = []
    for ln in lines:
        if ln.startswith("host ") or ln.endswith(" hooks"):
            out.append(BOLD + ln + RESET)
        elif "Inconsistent" in ln or "Unreachable" in ln or ln.startswith("warning:"):
            out.append(RED + ln + RESET)
        else:
            out.append(ln)
    return "\n".join(out)


def color_explain(text: str) -> str:
    out = []
    for ln in text.splitlines():
        if "Unreachable" in ln:
            out.append(RED + ln + RESET)
        elif ln.startswith("verdict:") and "Inconsistent" in ln:
            out.append(ln.replace("Inconsistent", RED + "Inconsistent" + RESET))
        elif ln.lstrip().startswith("because:"):
            out.append(YELLOW + ln + RESET)
        elif ln.startswith("observations:") or ln.startswith("flags:"):
            out.append(BOLD + ln + RESET)
        elif ln.lstrip().startswith("source="):
            out.append(CYAN + ln + RESET)
        else:
            out.append(ln)
    return "\n".join(out)


def picked(lines: list[str], wanted: list[str]) -> list[str]:
    return [l for l in lines if any(w in l for w in wanted)]


def hook_by_name(guest, report: str, name: str) -> str:
    """The id of the hook in a JSON report in the guest with an observation of
    the program `name` (summary lines carry no program name)"""
    return guest.ssh(
        "python3 -c 'import json,sys; print(next(h[\"id\"] for h in json.load(open(\"" + report + "\"))[\"hooks\"]"
        f" if any(o[\"raw\"].get(\"name\") == \"{name}\" for o in h[\"observations\"])))'"
    ).stdout.strip()


def record(scenario: str, spec: dict, stage: Path) -> Path:
    distro = spec["distro"]
    work = Path(tempfile.mkdtemp(prefix=f"hgn-demo-{scenario}-"))
    guest = run.Guest(work, run.golden_image(distro), packages=[])
    try:
        guest.wait_ready(timeout=300)
        guest.put(stage, "/tmp/stage")
        guest.put(run.HERE / "scenarios" / scenario, "/tmp/stage/scenario")
        guest.ssh("sudo rm -rf /opt/huginn-test && sudo mv /tmp/stage /opt/huginn-test && "
                  "sudo chown -R root:root /opt/huginn-test")
        kernel = guest.ssh("uname -r").stdout.strip()

        # "before" checks run before setup.sh to establish baseline state.
        before = [(cap, cmd, guest.ssh(f"cd /opt/huginn-test && sudo {cmd}", check=False).stdout.rstrip())
                  for cap, cmd in spec.get("before", [])]

        setup = guest.ssh("cd /opt/huginn-test && sudo bash -eu scenario/setup.sh >/dev/null 2>&1",
                          check=False)
        if setup.returncode != 0:
            raise RuntimeError(f"setup.sh exited {setup.returncode}: {setup.stderr.strip()}")

        # Every blind probe runs as root: tracefs, debugfs and nft are root-only,
        # so a non-root read would look "blind" for the wrong reason.
        blind = [(cap, cmd, guest.ssh(f"cd /opt/huginn-test && sudo {cmd}", check=False).stdout.rstrip())
                 for cap, cmd in spec["blind"]]

        baseline = old_explain = None
        if (stage / "huginn-baseline").exists() and "baseline_show" in spec:
            old = guest.ssh("sudo /opt/huginn-test/huginn-baseline scan").stdout.splitlines()
            baseline = [l for l in old if l.startswith("host ") or l.endswith(" hooks")
                        or l.startswith("warning:")] + picked(old, spec["baseline_show"])
            if spec.get("baseline_explain") and "focus_name" in spec:
                guest.ssh("sudo /opt/huginn-test/huginn-baseline scan --json > /tmp/old.json")
                old_id = hook_by_name(guest, "/tmp/old.json", spec["focus_name"])
                old_explain = (old_id, guest.ssh(
                    f"sudo /opt/huginn-test/huginn-baseline explain {old_id} /tmp/old.json | grep -v '^    '"
                ).stdout.rstrip())
        pretty = guest.ssh("sudo /opt/huginn-test/huginn scan").stdout
        guest.ssh("sudo /opt/huginn-test/huginn scan --json > /tmp/r.json")
        host_line = next((l for l in pretty.splitlines() if l.startswith("host ")), "")
        count_line = next((l for l in pretty.splitlines() if l.endswith(" hooks")), "")
        inconsistent = picked(pretty.splitlines(), spec.get("show", ["Inconsistent"]))
        inconsistent = [l for l in inconsistent if l != host_line]
        hit = next((l for l in inconsistent if spec["focus"] in l and not l.startswith("warning:")),
                   inconsistent[0])
        hook_id = hit.split()[0]
        if "focus_name" in spec:
            # Summary lines carry no program name: find the hook in the JSON
            hook_id = hook_by_name(guest, "/tmp/r.json", spec["focus_name"])
        explain = guest.ssh(
            f"sudo /opt/huginn-test/huginn explain {hook_id} /tmp/r.json | grep -v '^    '"
        ).stdout.rstrip()
    finally:
        guest.shutdown()

    cast = Cast()
    cast.pause(0.6)
    cast.line(f"{BOLD}huginn{RESET}  —  {scenario}  {DIM}({distro}, {kernel}){RESET}")
    cast.line(f"{DIM}{spec['caption']}{RESET}")
    cast.line()
    cast.pause(0.7)

    if before:
        cast.line(f"{DIM}# before the hook{RESET}")
        for cap, cmd, out in before:
            cast.prompt()
            cast.typed(f"sudo {cmd}")
            if out:
                cast.output(out)
            cast.line(f"{DIM}  ↑ {cap}{RESET}")
            cast.pause(0.5)
        cast.pause(0.4)
        cast.line()

    cast.line(f"{DIM}# plant the hook{RESET}" if before else f"{DIM}# plant the hooks{RESET}")
    for cmd in plant_commands(scenario):
        cast.prompt()
        cast.typed(cmd if cmd.startswith(("echo", "nft", "lib=")) else f"sudo {cmd}")
        cast.pause(0.15)
    cast.pause(0.6)
    cast.line()

    cast.line(f"{DIM}# {spec.get('blind_caption', "the usual tools don't see it")}{RESET}")
    for cap, cmd, out in blind:
        cast.prompt()
        cast.typed(f"sudo {cmd}")
        if out:
            cast.output(out)
        cast.line(f"{DIM}  ↑ {cap}{RESET}")
        cast.pause(0.5)
    cast.pause(0.5)
    cast.line()

    if baseline is not None:
        cast.line(f"{DIM}# {spec['baseline_caption']}{RESET}")
        cast.prompt()
        cast.typed(f"sudo huginn-old scan | grep -E '{'|'.join(spec['baseline_show'])}'")
        cast.pause(0.3)
        cast.output("\n".join(baseline))
        cast.pause(1.2)
        if old_explain:
            cast.prompt()
            cast.typed(f"sudo huginn-old explain {old_explain[0]}")
            cast.pause(0.3)
            cast.output(color_explain(old_explain[1]))
            cast.pause(1.2)
        cast.line()

    show = spec.get("show", ["Inconsistent"])
    if "now_caption" in spec:
        cast.line(f"{DIM}# {spec['now_caption']}{RESET}")
    elif "flag" in spec:
        cast.line(f"{DIM}# huginn now checks the hook can be called, not only that it is attached{RESET}")
    else:
        cast.line(f"{DIM}# huginn reconciles every source and flags what disagrees{RESET}")
    cast.prompt()
    cast.typed(f"sudo huginn scan | grep {show[0]}" if len(show) == 1
               else f"sudo huginn scan | grep -E '{'|'.join(show)}'")
    cast.pause(0.3)
    cast.output(color_scan([host_line, count_line, *inconsistent]))
    cast.pause(0.9)
    cast.line()

    cast.prompt()
    cast.typed(f"sudo huginn explain {hook_id}")
    cast.pause(0.3)
    cast.output(color_explain(explain))
    cast.pause(2.0)

    cast_path = OUT / f"{scenario}.cast"
    cast.write(cast_path)
    shutil.rmtree(work, ignore_errors=True)
    return cast_path


def render_gif(cast: Path) -> bool:
    if not shutil.which("agg"):
        return False
    gif = cast.with_suffix(".gif")
    subprocess.run(["agg", "--theme", "asciinema", "--font-size", "14",
                    str(cast), str(gif)], check=True)
    return True


def render_mp4(cast: Path) -> Path:
    """The GIF as an H.264 MP4 master at its native size."""
    gif, mp4 = cast.with_suffix(".gif"), cast.with_suffix(".mp4")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", str(gif),
                    "-movflags", "+faststart", "-pix_fmt", "yuv420p", "-c:v", "libx264",
                    "-crf", "17", "-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2", str(mp4)], check=True)
    return mp4


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-s", "--scenario", action="append", choices=sorted(DEMOS))
    ap.add_argument("--no-gif", action="store_true")
    ap.add_argument("--mp4", action="store_true", help="also encode each GIF as an MP4 master")
    ap.add_argument("--baseline", type=Path, help="an older huginn binary to show first")
    args = ap.parse_args()
    scenarios = args.scenario or list(DEMOS)

    OUT.mkdir(exist_ok=True)
    stage = OUT / ".stage"
    run.build_stage(stage)
    if args.baseline:
        shutil.copy2(args.baseline, stage / "huginn-baseline")
    for distro in {DEMOS[s]["distro"] for s in scenarios}:
        run.golden_image(distro)

    for scenario in scenarios:
        run.log(f"recording {scenario} ({DEMOS[scenario]['distro']})")
        cast = record(scenario, DEMOS[scenario], stage)
        gif = (not args.no_gif) and render_gif(cast)
        if gif and args.mp4:
            run.log(f"  wrote {render_mp4(cast).name}")
        run.log(f"  wrote {cast.relative_to(run.HERE)}"
                + (f" and {cast.with_suffix('.gif').name}" if gif else ""))
    shutil.rmtree(stage, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
