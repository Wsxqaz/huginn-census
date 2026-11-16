#!/usr/bin/env python3
"""Record asciinema demos of huginn catching each planted hook.

For every detection scenario this boots the same disposable VM the test suite
uses (reusing run.py's Guest), runs the scenario's setup.sh to plant the hooks,
then runs `huginn scan` and captures its human-readable output. The planting
commands and the real scan output are written as an asciinema v2 .cast under
tests/vm/demo/, with the Inconsistent lines highlighted. If `agg` is on PATH,
each .cast is also rendered to a .gif.

Usage:
    tests/vm/demo.py                 # every detection scenario
    tests/vm/demo.py -s kmod-hidden  # one scenario
    tests/vm/demo.py --no-gif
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

# scenario -> (distro, one-line caption). Each produces at least one Inconsistent
# hook; the distro is the one whose kernel shows the richest result.
DEMOS = {
    "kmod-hidden":     ("fedora44", "A module unlinks itself from the module list, then hooks everything"),
    "ftrace-hidden":   ("fedora44", "An ftrace hook spliced out of ftrace_ops_list, site left patched"),
    "kprobe-hidden":   ("fedora44", "A kprobe suppressed from kprobes/list but kept in kprobe_table"),
    "nf-hidden":       ("fedora44", "A netfilter hook dropped from the nfnetlink dump"),
    "nf-patch":        ("fedora44", "A netfilter hook entry rewritten in place, differing from its ops"),
    "bpf-hidden":      ("fedora44", "A held bpf prog removed from prog_idr but still in kallsyms"),
    "lsm":             ("fedora44", "A free LSM static-call slot taken and turned on"),
    "tracepoint":      ("fedora44", "A tracepoint's static call redirected with no probe to back it"),
    "livepatch-hidden": ("fedora44", "A livepatch that deleted its sysfs entry but stays applied"),
}

# Commands worth showing as the "planting" step; the rest of setup.sh is build
# noise and assertions.
PLANT_VERBS = ("insmod", "modprobe", "nft", "bpftool", "echo", "setsid")

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
RED = "\x1b[1;31m"
DIM = "\x1b[2m"
GREEN = "\x1b[1;32m"
CYAN = "\x1b[36m"


class Cast:
    """Builds an asciinema v2 recording programmatically."""

    def __init__(self, width: int = 98, height: int = 32):
        self.w, self.h = width, height
        self.t = 0.0
        self.events: list = []

    def _emit(self, text: str) -> None:
        self.events.append([round(self.t, 3), "o", text])

    def pause(self, dt: float) -> None:
        self.t += dt

    def prompt(self) -> None:
        self._emit(f"{GREEN}hgn{RESET}:{CYAN}~{RESET}$ ")

    def typed(self, command: str, cps: float = 32.0) -> None:
        """Type a command a character at a time, then press enter."""
        for ch in command:
            self._emit(ch)
            self.t += 1.0 / cps
        self.pause(0.25)
        self._emit("\r\n")

    def line(self, text: str = "", dt: float = 0.0) -> None:
        self._emit(text + "\r\n")
        self.t += dt

    def output(self, text: str, dt: float = 0.04) -> None:
        for ln in text.splitlines():
            self._emit(ln + "\r\n")
            self.t += dt

    def write(self, path: Path) -> None:
        header = {
            "version": 2,
            "width": self.w,
            "height": self.h,
            "timestamp": int(time.time()),
            "idle_time_limit": 1.5,
            "env": {"TERM": "xterm-256color", "SHELL": "/bin/bash"},
        }
        with path.open("w") as f:
            f.write(json.dumps(header) + "\n")
            for ev in self.events:
                f.write(json.dumps(ev) + "\n")


def plant_commands(scenario: str) -> list[str]:
    """The real hook-planting commands from a scenario's setup.sh."""
    text = (run.HERE / "scenarios" / scenario / "setup.sh").read_text()
    cmds = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.split()[0] in PLANT_VERBS:
            cmds.append(line.rstrip(" &"))
    return cmds


def colorize_scan(text: str) -> str:
    out = []
    for ln in text.splitlines():
        if ln.startswith("host ") or ln.endswith(" hooks"):
            out.append(BOLD + ln + RESET)
        elif "Inconsistent" in ln:
            out.append(RED + ln + RESET)
        elif "Known" in ln or "Explained" in ln:
            out.append(DIM + ln + RESET)
        else:
            out.append(ln)
    return "\n".join(out)


def record(scenario: str, distro: str, caption: str, stage: Path) -> Path:
    work = Path(tempfile.mkdtemp(prefix=f"hgn-demo-{scenario}-"))
    guest = run.Guest(work, run.golden_image(distro), packages=[])
    try:
        guest.wait_ready(timeout=300)
        guest.put(stage, "/tmp/stage")
        guest.put(run.HERE / "scenarios" / scenario, "/tmp/stage/scenario")
        guest.ssh("sudo rm -rf /opt/huginn-test && sudo mv /tmp/stage /opt/huginn-test && "
                  "sudo chown -R root:root /opt/huginn-test")
        setup = guest.ssh("cd /opt/huginn-test && sudo bash -eu scenario/setup.sh >/dev/null 2>&1",
                          check=False)
        if setup.returncode != 0:
            raise RuntimeError(f"setup.sh exited {setup.returncode}: {setup.stderr.strip()}")
        kernel = guest.ssh("uname -r").stdout.strip()
        scan = guest.ssh("sudo /opt/huginn-test/huginn scan")
        flagged = sum(1 for ln in scan.stdout.splitlines() if "Inconsistent" in ln)
    finally:
        guest.shutdown()

    cast = Cast()
    cast.pause(0.6)
    cast.line(f"{BOLD}huginn{RESET}  —  {scenario}  ({distro}, {kernel})")
    cast.line(f"{DIM}{caption}{RESET}")
    cast.line()
    cast.pause(0.8)
    cast.line(f"{DIM}# plant the hooks{RESET}")
    for cmd in plant_commands(scenario):
        cast.prompt()
        cast.typed(f"sudo {cmd}" if not cmd.startswith(("echo", "nft")) else cmd)
        cast.pause(0.2)
    cast.pause(0.7)
    cast.line()
    cast.line(f"{DIM}# a read-only census of every kernel hook{RESET}")
    cast.prompt()
    cast.typed("sudo huginn scan")
    cast.pause(0.4)
    cast.output(colorize_scan(scan.stdout))
    cast.pause(1.0)
    cast.line()
    cast.line(f"{RED}→ {flagged} hook(s) flagged Inconsistent{RESET}")
    cast.pause(2.0)

    cast_path = OUT / f"{scenario}.cast"
    cast.write(cast_path)
    shutil.rmtree(work, ignore_errors=True)
    return cast_path


def render_gif(cast: Path) -> bool:
    if not shutil.which("agg"):
        return False
    gif = cast.with_suffix(".gif")
    subprocess.run(["agg", "--theme", "asciinema", "--font-size", "13",
                    str(cast), str(gif)], check=True)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-s", "--scenario", action="append", choices=sorted(DEMOS))
    ap.add_argument("--no-gif", action="store_true")
    args = ap.parse_args()
    scenarios = args.scenario or list(DEMOS)

    OUT.mkdir(exist_ok=True)
    stage = OUT / ".stage"
    run.build_stage(stage)
    for distro in {DEMOS[s][0] for s in scenarios}:
        run.golden_image(distro)

    for scenario in scenarios:
        distro, caption = DEMOS[scenario]
        run.log(f"recording {scenario} ({distro})")
        cast = record(scenario, distro, caption, stage)
        gif = (not args.no_gif) and render_gif(cast)
        run.log(f"  wrote {cast.relative_to(run.HERE)}" + (f" and {cast.with_suffix('.gif').name}" if gif else ""))
    shutil.rmtree(stage, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
