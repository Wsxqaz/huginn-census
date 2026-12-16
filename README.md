# huginn

A census of everything that can observe or change execution in a running Linux
kernel: BPF programs and links, kernel modules, livepatches, ftrace trampolines,
kprobes and uprobes, netfilter hooks, and fanotify listeners.

For each hook huginn answers three questions:

1. **What is hooked?** Every hook it can find, with where it attaches.
2. **Who owns it?** The holding process, its executable and sha256, the package
   that installed it, and the vendor if it is a known product.
3. **Do independent views agree?** Each BPF program is looked for through
   kernel structures that fail independently. A program that one view shows and
   another hides is flagged `Inconsistent`, the signal that something is hiding.

huginn is a single static binary. It runs once as root, prints a report, and
exits. There is no agent, server, or kernel component, and it never changes
kernel state.

> **Status:** pre-release (0.0.1). The name is a working title. Interfaces and
> the JSON schema may still change.

## Quick start

```bash
cargo build --release
sudo ./target/release/huginn scan
```

Example (trimmed) from a Fedora 44 VM running bpftrace:

```text
host hgn  kernel 6.19.10-300.fc44.x86_64  lockdown none
46 hooks
  h0     BpfProg BpfProgTag("101587efea831d9c") Known systemd
  h3     BpfProg BpfProgTag("59f4a931744dcdc6") Known bpftrace
  h9     BpfProg BpfProgTag("dd641df261d8bee2") Unexplained - [Orphan]
  h11    BpfLink BpfLinkId(4) Unexplained - [Orphan]
  h31    KernelModule Module("nfnetlink") Explained kernel-modules-core
  h45    Ftrace Function("do_unlinkat") Unexplained -
1 checks skipped:
  nfnetlink_hooks: nfnetlink_hook module not loaded and huginn does not load modules (...)
```

Checks that could not run are always listed, so a missing check is never
mistaken for a clean result.

Two kernel switches unhook registered hooks without unregistering them, so
every list still shows hooks that no longer run. `huginn scan` reads both and
warns when either is off:

```text
warning: kernel.ftrace_enabled=0: registered hooks are not patched in and do not run
warning: kprobes/enabled=0: registered hooks are not patched in and do not run
```

- `kernel.ftrace_enabled=0` (`/proc/sys/kernel/ftrace_enabled`) unpatches
  every ftrace site: `enabled_functions` goes empty, and BPF trampolines
  (fentry, fexit, LSM) and ftrace-based kprobes stop running while their links
  and probes stay.
- `kprobes/enabled=0` (`/sys/kernel/debug/kprobes/enabled`) disarms every
  kprobe, though `kprobes/list` still lists it.

A third case leaves hooks attached and patched in, yet never called. A kernel
can have the BPF LSM built in without `bpf` in its `lsm=` list, as stock
Ubuntu does. BPF LSM programs then load and attach, and their trampolines are
patched in, but `security_<hook>()` only calls LSMs that registered at boot,
so nothing calls them. `huginn scan` reads the active LSMs from
`/sys/kernel/security/lsm` and warns:

```text
warning: the BPF LSM is not active (lsm=lockdown,capability,landlock,yama,apparmor): 2 BPF LSM link(s) are attached but the kernel never calls them
```

A scan taken with either switch off is blinded, not clean. The JSON report carries
both as `host.ftrace_enabled` and `host.kprobes_enabled` (`null` if
unreadable) and the LSM list as `host.active_lsms`. SARIF lists the warnings
as notifications on the invocation. Each hook a switch leaves unpatched is
flagged `Unpatched`, and each BPF LSM link and program nothing calls is
flagged `Unreachable`.

## Usage

```text
huginn scan [--json | --sarif]          inventory this host (needs root)
huginn diff BASELINE [CURRENT] [--json] compare against a saved report
huginn explain ID [REPORT]              all observations for one hook
```

- **`scan`** prints a summary by default. `--json` gives the full report
  (schema version 1), and `--sarif` gives SARIF 2.1.0 for code-scanning tools.
- **`diff`** compares a saved baseline to a second report, or to a live scan
  when `CURRENT` is omitted. Hooks are matched on their kernel identity, not
  the positional `h<N>` id. Exit status: 0 = no differences, 1 = differences,
  2 = error.
- **`explain`** shows one hook's owner, flags, and every source's raw
  observation. It reads the report from a file or from stdin.

```bash
sudo huginn scan --json > baseline.json
# later
sudo huginn diff baseline.json
huginn explain h7 baseline.json
```

`huginn scan` refuses to run without root (exit 2). Without root, BPF
symbols and tracefs are hidden, and a partial scan would look cleaner than the
host really is. See also `man ./dist/huginn.8`.

## What it reads

| Hook class | Collector | Kernel interface | Group |
|---|---|---|---|
| BPF programs | `bpf_prog_idr` | `BPF_PROG_GET_NEXT_ID` / `OBJ_GET_INFO_BY_FD` | A |
| BPF links | `bpf_link_idr` | `BPF_LINK_GET_NEXT_ID` | A |
| BPF programs | `bpf_kallsyms` | `bpf_prog_<tag>` symbols in `/proc/kallsyms` | B |
| BPF programs | `proc_bpf_fdinfo` | `anon_inode:bpf-prog` fds in `/proc/*/fdinfo` | C |
| BPF links | `proc_bpf_fdinfo` | `anon_inode:bpf_link` fds in `/proc/*/fdinfo` | C |
| BPF programs, kprobes and uprobes on perf events | `proc_perf_events` | `BPF_TASK_FD_QUERY` on each `anon_inode:[perf_event]` fd | C |
| BPF programs attached to cgroups | `bpf_cgroup_attach` | `BPF_PROG_QUERY` on every cgroup of the v2 tree | C |
| BPF programs and links pinned in a bpffs | `bpffs_pins` | `BPF_OBJ_GET` on every file of every mounted bpffs | C |
| processes holding BPF programs' maps | `proc_bpf_map_holders` | `anon_inode:bpf-map` fds in `/proc/*/fdinfo`, and each program's map ids | C |
| ftrace / fentry trampolines | `tracefs_enabled_functions` | tracefs `enabled_functions` | E |
| kprobes, uprobes, fprobes | `tracefs_dynamic_events` | tracefs `dynamic_events` | – |
| uprobes of BPF links | `bpf_link_idr` | `perf_event` (6.6+) and `uprobe_multi` (6.8+) link info | A |
| kprobes (incl. BPF perf kprobes) | `tracefs_kprobes_list` | `/sys/kernel/debug/kprobes/list` | – |
| kprobes and their handlers | `kmem_kprobes` | `kprobe_table`, read from kernel memory | – |
| uprobes, their handlers and the functions they're on | `kmem_uprobes` | `uprobes_tree`, read from kernel memory; each file's symbols | – |
| kernel modules | `proc_modules` | `/proc/modules` (taint letters) | – |
| kernel modules | `sys_module` | `/sys/module/*/initstate` (module kobjects) | – |
| kernel modules | `kmem_module_list` | `modules` list, read from kernel memory | – |
| kernel modules | `kmem_mod_tree` | `mod_tree` address-lookup tree, read from kernel memory | – |
| ftrace callbacks | `kmem_ftrace_ops` | `ftrace_ops_list` and each ops' filter hash, read from kernel memory | – |
| livepatches | `sys_livepatch` | `/sys/kernel/livepatch` | – |
| livepatches and the functions they replace | `kmem_livepatch` | `klp_patches`, read from kernel memory | – |
| netfilter hooks | `nfnetlink_hooks` | `NFNL_SUBSYS_HOOK` dump, per family/hook and per device for netdev ingress/egress, in every network namespace | – |
| netfilter hooks | `kmem_nf_hooks` | each namespace's `nf_hook_entries` tables and each device's ingress/egress tables, read from kernel memory | – |
| tracepoint probes and static calls | `kmem_tracepoints` | every `struct tracepoint` (core kernel and each module), read from kernel memory | – |
| LSM hooks | `kmem_lsm` | `static_calls_table` (6.12+) or `security_hook_heads`, read from kernel memory | – |
| notifier chain callbacks | `kmem_notifiers` | well-known chain heads (keyboard, module, netdev, panic, ...) and each namespace's `netdev_chain`, read from kernel memory | – |
| fanotify listeners | `proc_fanotify` | fanotify fds in `/proc/*/fdinfo` | – |
| inline hooks | `kmem_text_entries` | the first instructions of every core-kernel function, read from kernel memory | – |

**Source groups.** Collectors that read the same kernel structure share a
single point of failure, so they count as one view. A BPF program seen in
kallsyms (B) or in a process's fd table (C) but missing from the kernel's
program list (A) is `Inconsistent`. A program missing from kallsyms alone is
not, because that has benign causes such as the JIT being off.

**Holders other than a process's program fd.** A program can be kept
loaded and attached by more than an fd on it. Each of these is an owner or
an attach point:

- **BPF links** held by a process (`anon_inode:bpf_link`): the link, and
  the program it keeps loaded, are attributed to the process, like a
  program fd. A tool that closed its program fd after attaching (bpftrace,
  libbpf skeletons) still owns its programs.
- **Perf events.** A program attached to a kprobe, uprobe or tracepoint
  through a perf event (bpftrace, libbpf's `attach_kprobe`, Aya) is owned
  by the process holding the event's fd, found with `BPF_TASK_FD_QUERY` as
  `bpftool perf` does. The kprobe in `kprobes/list` gets that owner too.
- **Cgroups.** `BPF_PROG_QUERY` on each cgroup lists what is attached to
  it, including programs attached the old way (`BPF_PROG_ATTACH`), which
  make no link: systemd's IP firewall and device filters, container
  runtimes' device filters. Each attachment records the cgroup, the attach
  type (`cgroup_inet_egress`) and the attach flags (`override`, `multi`). A
  program a cgroup lists that the kernel can't open by its id was taken out
  of the program IDR while still attached, and is `Inconsistent`.
- **bpffs pins.** A pinned program or link needs no process. It is opened
  through the pin, not the IDR, and its paths go in the hook's `pins`; a
  pinned hook is not `Orphan`. A pinned link pins its program too.

All four are group C: a program or link they show and the IDR walk
doesn't is `Inconsistent`, and the message names what showed it (`in a
bpffs pin but not the bpf prog IDR`).

**Hooks defeated without being detached.** A hook can stay attached,
listed and patched in, and still not do its job:
- **Shadowed cgroup programs.** A program attached to a cgroup with
  `BPF_F_ALLOW_OVERRIDE` is replaced, for any cgroup below, by whatever that
  cgroup attaches itself. `bpf_cgroup_attach` asks each cgroup with
  processes which programs run for it (`BPF_F_QUERY_EFFECTIVE`), and
  records for each attachment how many of the cgroups it covers run it
  (`processes_below`, `runs_for`). One replaced for some of them is
  `Shadowed`, naming where and what runs instead; one with no process in its
  cgroup or below is `Unreachable`.
- **Foreign map holders.** A program's maps hold its configuration, and
  whoever holds a map fd can rewrite it: turn a filter off, empty an
  allowlist. `proc_bpf_map_holders` finds every process holding a map of a
  program. A holder that isn't the program's owner, runs another
  executable, and isn't from the owner's package is `ForeignMapHolder`.

**Cgroup filters with no holder.** systemd and container runtimes attach a
filter and close it. Such a program is `Known` when its type and name are
the tool's and every cgroup it is attached to is the kind the tool makes
(the hook's `cgroup_filter` names which):
- systemd IP firewall (`cgroup_skb`, `sd_fw_ingress`/`sd_fw_egress`) and
  device filter (`cgroup_device`, `sd_devices`), on unit cgroups
  (`*.slice`, `*.scope`, `*.service`, ...);
- container runtime device filters (`cgroup_device`) on pod and container
  cgroups (`kubepods*`, `docker-*`, `cri-containerd-*`, `crio-*`,
  `libpod-*`).

**Containers.** Netfilter hooks are read in every network namespace huginn can
reach: through a process, an open namespace fd, or a bind mount under
`/run/netns`. An nft chain is keyed by namespace, family, table and chain, so a
container's `inet filter input` never merges with the host's. Built-in hooks
such as SELinux's are one hook, with an observation per namespace.

**Kprobes.** The two kprobe sources read different kernel lists. Every trace
kprobe in `dynamic_events` registers a kernel kprobe when it is created, even
while disabled, so it must also appear in `kprobes/list`. One that doesn't is
`Inconsistent` (`huginn explain` gives the counts). The reverse is normal: BPF
and module kprobes never appear in `dynamic_events`. Probes on module symbols
(`mod:sym`) are not checked, because they stay unregistered until the module
loads.

**Attach sites.** A hook can be registered and still not run, if the code
patch that calls it is gone. `enabled_functions` lists every patched site, so
a hook whose site it doesn't list is flagged `Unpatched`:

- a BPF tracing link (fentry, fexit, fmod_ret, LSM) on a kernel function whose
  trampoline no direct call goes to. The kernel names each trampoline
  `bpf_trampoline_<key>`, keyed `btf_obj_id << 32 | 0x80000000 | btf_id`, and
  the link reports both ids. Links on BPF programs (freplace, fentry on a
  program) are patched without ftrace and are not checked.
- a `[FTRACE]` kprobe, neither disabled nor gone, on a function
  `enabled_functions` doesn't list.

**Reachable LSM programs.** A BPF LSM link (`lsm_mac`, `lsm_cgroup`) and
the program it attaches are flagged `Unreachable` when
`/sys/kernel/security/lsm` doesn't list `bpf`, or when `kmem_lsm` finds no bpf
entry for the program's hook in the kernel's LSM hook tables, or finds that
entry's static key off. The two views of whether the BPF LSM registered are
also compared: `lsm:bpf` slots in kernel memory while
`/sys/kernel/security/lsm` doesn't list `bpf` make `lsm:bpf` `Inconsistent`.

**Uprobes.** `kmem_uprobes` walks the kernel's own table of uprobes
(`uprobes_tree`), which no user-space interface lists whole: tracefs shows
the ones it made, a perf event or BPF link the ones it attaches to, and one
a module registers with `uprobe_register()` shows nowhere else. Every view
keys a uprobe by the probed file's inode and the offset in it
(`uprobe:inode 1234+0x3e2a0`), stat-ing the path it reports; a perf event's
path is looked up under its holder's `/proc/<pid>/root`, so container paths
resolve. Each consumer's handler names who placed the probe
(`uprobe_dispatcher`: tracefs or a perf event; `uprobe_multi_link_handler`:
a BPF `uprobe_multi` link; a module's function: that module, which owns the
hook). A handler in no module and with no symbol is `UnbackedCode`. A
`uprobe_multi` handler on a uprobe while the link IDR has no `uprobe_multi`
link is `Inconsistent`.

The function a uprobe is on is read from the file's `.symtab` or `.dynsym`
(`symbol`), with what a probe there sees (`capability`): `tls_plaintext`
(`SSL_write`, `SSL_read`, GnuTLS, NSS, Go's `crypto/tls`, rustls),
`authentication` (`pam_*`) or `shell_input` (`readline`). The summary
lists those uprobes after the hooks, except `Unreachable` ones:

```
uprobes on functions that see secrets:
  h46    tls_plaintext  SSL_write in /lib64/libssl.so.3  bpftrace
```

A uprobe on a file that was deleted or renamed over (a package upgrade
replaces libraries this way), which no process still maps, is
`Unreachable`: no process can map that file again. So is a uprobe a perf
event or BPF link names by a path the kernel's table has no uprobe on: the
file there was replaced after the probe was made.

With `ftrace_enabled=0` every such link and kprobe is `Unpatched`, and an
enabled `ftrace_ops` that `enabled_functions` doesn't list is `Unpatched`
rather than `Inconsistent`. With `kprobes/enabled=0` every kprobe is.

**Kernel memory.** The `kmem_*` collectors walk structures with no
user-space API, or whose API is the code a rootkit hooks. They read
`/proc/kcore` (read-only), find globals in `/proc/kallsyms`, and take every
struct layout from the running kernel's BTF, so no offsets are compiled in.
They need `CONFIG_PROC_KCORE`, `CONFIG_DEBUG_INFO_BTF` and
`CONFIG_KALLSYMS_ALL`, and are skipped under `lockdown=confidentiality`.

- **Modules** are compared across four views. A module that unlinks itself
  from the `modules` list disappears from `lsmod`, `/proc/modules` and
  kallsyms, but has to stay in `mod_tree` (the kernel uses it to attribute
  code addresses) and in sysfs. A module seen by some views and not others is
  `Inconsistent`.
- **ftrace** callbacks name the code behind each function in
  `enabled_functions`: `kprobe_ftrace_handler`, a BPF trampoline, livepatch,
  or a module's own handler. A patched function no `ftrace_ops` covers, or an
  ops patching a function `enabled_functions` doesn't list, is `Inconsistent`.
  A callback that kallsyms can't name (a hidden module's memory, or memory no
  module covers) also gets the `UnbackedCode` flag. Code inside the memory of
  a module on the kernel's module list is backed by that module even when
  kallsyms has no symbol for it (WSL2 ships modules with stripped symbol
  tables); the check goes by address and by the `struct module` on the list,
  not by name. A callback in a module makes that module the hook's owner.
- **Netfilter** hook tables are read in every namespace on
  `net_namespace_list`, including ones no process or mount reaches, and on
  kernels without `nfnetlink_hook` (such as Debian's). nft chains are named
  through nf_tables' module BTF and BPF programs by id, so each entry merges
  with its `nfnetlink_hooks` sighting. Netdev ingress and egress hooks are
  read from every device in every namespace and carry the device name. A
  different number of entries in the two views for one namespace, hook and
  device is `Inconsistent`. So is an entry whose
  function differs from the `nf_hook_ops` it was registered with (patched in
  place, which nfnetlink can't see), and a hook function kallsyms can't name
  gets `UnbackedCode`.
- **kprobes**: `kprobe_table` is the table `kprobes/list` prints through a
  show function. The two must hold the same probes of each type; a difference
  is `Inconsistent`. The table also gives each probe's handlers, so a probe a
  module registered with `register_kprobe` is owned by that module, and a
  handler kallsyms can't name gets `UnbackedCode`.
- **Livepatches** on `klp_patches` are compared with `/sys/kernel/livepatch`.
  A patch that removed its sysfs directory is still registered and applied,
  and is `Inconsistent`. Each patch lists the functions it replaces and the
  code that replaces them.
- **Tracepoints** have no user-space listing of their probes. huginn reads
  each tracepoint's probe array, in the core kernel and in every module
  (hidden ones included), and names each probe: trace events
  (`trace_event_raw_event_*`), perf (`perf_trace_*`), BPF raw tracepoints
  (`__bpf_trace_*`, with the program's id), or a module's own function, which
  makes that module the owner. Each probe is its own hook, keyed
  `tp:<tracepoint> <probe>`. A tracepoint's call site jumps through a static
  call that the kernel points at its only probe, or at its iterator; one
  pointing anywhere else was patched to run code no probe list shows, and is
  `Inconsistent` (reported as `tp:<tracepoint>` if it has no probes). Probes
  and static call targets kallsyms can't name get `UnbackedCode`.
- **LSM hooks** are read from the kernel's hook tables: the static call
  table on 6.12+, the per-hook lists before that. Each LSM (`lsm:selinux`,
  `lsm:apparmor`, `lsm:bpf`, ...) is one hook listing every slot it holds.
  Security modules are built in and register once at boot, so a hook in a
  loadable module is `Inconsistent`. So is a static call that doesn't target
  the function of the LSM that claimed the slot, a slot no LSM claimed that is
  turned on or has a target (reported as `lsm:unclaimed`), and on older
  kernels an entry on a list it doesn't point back at. Hook functions
  kallsyms can't name get `UnbackedCode`.
- **Notifier chains** hold the callbacks the kernel runs on events. huginn
  reads the ones rootkits and keyloggers use: `keyboard_notifier_list` and
  `vt_notifier_list` (keystrokes), `module_notify_list` (module loads),
  `netdev_chain` (globally and per network namespace), the address,
  netlink, USB, die, panic, reboot, power and crypto chains. A module's
  callbacks on one chain are one hook, keyed `notifier:<chain> <module>`; core
  kernel callbacks are grouped as `vmlinux`. The module owns the hook, and a
  callback kallsyms can't name gets `UnbackedCode`.
- **Inline hooks** bypass every hook API: the function's own first bytes are
  overwritten with a jump, so no list records them. huginn reads the entry of
  every core-kernel function (after `endbr64` and the `__fentry__` slot) and
  decodes any jump or call there. Core code never links to a module, so an
  entry that leads into module memory, or memory nothing backs, was written at
  run time. Targets in core text and in generated code (ftrace and BPF
  trampolines, optimized kprobes) are the kernel's own patching and are left to
  the collectors above. The one API that puts module code at an entry is an
  ftrace direct call, which `enabled_functions` lists; an entry it doesn't list
  is `Inconsistent`, keyed by the function. A target kallsyms can't name gets
  `UnbackedCode`. Static call trampolines, CFI and padding preambles are
  skipped, since rewriting them is their purpose.

Code in a module that unlinked itself is still named, from the module's own
symbol table, the same one the kernel's `%ps` uses.

**Groups column.** The groups (A, B, C, E) exist only for BPF. A dash means the
collector has no independent view from another group. Modules, ftrace,
kprobes, netfilter and livepatches are cross-checked collector by collector
instead, as described above. Tracepoints and LSM hooks have one view each,
checked against the rules the kernel itself keeps for them. Notifier chains
have one view, checked only for code kallsyms can't name. Inline hooks are
checked against ftrace's own record of the entries it patched.

**Read-only.** huginn does not load BPF programs, add probes, write to kernel
interfaces, or load modules. Kernel memory is only read, through
`/proc/kcore`. Querying netfilter hooks would make the kernel
auto-load `nfnetlink_hook.ko`, so that check only runs when the module is
already loaded or built in. Otherwise it is reported as skipped. Run
`modprobe nfnetlink_hook` yourself to include netfilter hooks.

## Verdicts and flags

| Verdict | Meaning |
|---|---|
| `Known` | Matches a catalog entry (`catalog/entries/*.yaml`). A held hook matches by its holder's exact executable path or package, and only if the holder runs in huginn's user namespace. A program no process holds can match by name prefix. A module matches only by package (see [catalog/README.md](catalog/README.md)). |
| `Explained` | Owned by an installed rpm/dpkg package, but not in the catalog. A holder in another mount namespace gets no package, and neither does a module whose loaded build isn't the packaged file. |
| `Unexplained` | No owner, or an owner that no package installed. |
| `Inconsistent` | Seen by some independent views and hidden from others. Investigate first. |

Flags add detail:
- `Orphan`: no process holds the program or link open, and no bpffs pin
  keeps it.
- `DeletedExe` / `MemfdExe`: the owner runs from a deleted file or from memory.
- `NotFiring`: the program never ran. Only reported while
  `kernel.bpf_stats_enabled=1`, because the run counters don't advance
  otherwise.
- `OutOfTree` / `UnsignedModule`: from the kernel module taint letters.
- `UnbackedCode`: an ftrace callback, netfilter hook, kprobe handler,
  tracepoint probe or static call, LSM hook, notifier callback, livepatch
  function, or inline-hook target points at code kallsyms doesn't name.
- `Unpatched`: the hook is registered but its attach site is not patched in,
  so it doesn't run. The detail names the switch that is off
  (`ftrace_enabled=0`, `kprobes/enabled=0`) or the site `enabled_functions`
  doesn't list.
- `Unreachable`: the hook is registered and patched in, but the kernel never
  calls it: a BPF LSM program while the BPF LSM isn't active, or while the
  LSM hook tables hold no callable bpf entry for its hook; a uprobe on a file
  that was deleted or replaced, which no process still maps; a cgroup program
  with no process in its cgroup or below.
- `Shadowed`: a cgroup program that an override attached below replaces for
  some of the processes it covers.
- `ForeignMapHolder`: a process other than the owner, running another
  executable from no shared package, holds one of the program's maps.

## Building

Requires Rust 1.85+. To build a fully static binary that runs on any x86-64
distro:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

`dist/` has an RPM spec, the man page, and [build notes](dist/BUILDING.md).

## Testing

```bash
cargo test            # unit and CLI tests, no root needed
tests/vm/run.py       # end-to-end tests in disposable VMs
```

The VM suite boots clean Debian 12 (kernel 6.1) and Fedora 44 (6.19) cloud
images, and Ubuntu 24.04 (6.8, BPF LSM built in but not active) for the
scenarios it lists, under qemu/KVM without root. In each one it creates known hooks (pinned
and process-held BPF programs, an fentry program, a kprobe, a BPF kprobe held
through a perf event, cgroup filters attached with no link, nft chains, an
out-of-tree module that hooks functions through ftrace and kprobes and adds a
netfilter hook, visible or unlinked from the module list, and a livepatch,
visible or removed from sysfs), scans, and checks the report. It also fails any scan that makes the kernel load a
module. See [tests/vm/README.md](tests/vm/README.md).

## Demos

`huginn scan` is a read-only census: it lists every kernel hook and flags the
ones no independent source can vouch for. Each recording boots a disposable VM,
plants one evasion technique, shows the stock tool that is now blind to it
(`lsmod`, `kprobes/list`, `bpftool`, ...), then lets `huginn scan` flag it and
`huginn explain` name the reason and the sources that disagree.

![a hidden module's hooks flagged across every class](tests/vm/demo/kmod-hidden.gif)

Above: a module unlinks itself from the module list, then hooks ftrace, a
kprobe, two tracepoints, an LSM slot, two notifier chains and netfilter. Every
one of its hooks is flagged `UnbackedCode`, because the code behind it lives in
a module kallsyms can no longer see.

Eight more, one per technique — a kprobe hidden from `kprobes/list`, an ftrace
hook unlinked from `ftrace_ops_list`, a netfilter hook dropped from the
nfnetlink dump or rewritten in place, a bpf prog removed from `prog_idr`, a
stolen LSM slot, a redirected tracepoint, and a livepatch hidden from sysfs —
are in [tests/vm/demo/](tests/vm/demo/), recorded by
[tests/vm/demo.py](tests/vm/demo.py).

## Layout

```text
huginn-core/        data model, scan engine, attribution, catalog, cross-source checks,
                    diff, SARIF
huginn-collectors/  one module per kernel interface
huginn-cli/         the `huginn` binary
catalog/            known products (YAML mirror of the built-in catalog)
dist/               man page, RPM spec, build notes
tests/vm/           VM end-to-end suite
tools/              code generators (BPF enum names from the kernel's uapi headers)
```

## Known gaps

- **Links only the kernel holds.** A link no process holds and no bpffs pins
  (a cgroup link whose fd was closed, or one a kernel subsystem keeps) still
  shows `Orphan`.
- **ftrace trampolines are not attributed.** A trampoline in `enabled_functions`
  is not yet joined back to the BPF program or link that installed it.
- **Inline hooks: entries of core text only.** A patch deeper in a function,
  in a module's own text, or one that jumps to core-text gadgets is not seen,
  nor is a breakpoint (`int3`) at an entry. This is not a full text-integrity
  check against `vmlinux`; that belongs to tools like LKRG. x86-64 only.
- **Trampolines must go through ftrace.** The `Unpatched` check on BPF
  tracing links assumes trampolines are attached as ftrace direct calls
  (`CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, as on x86-64). Where the kernel
  patches them in without ftrace, every tracing link would be flagged.
- **Notifier chains are a fixed list.** Only the chains named above are read;
  a chain huginn doesn't know about isn't.
- **No load-time event view.** Source group D (BPF LSM ledger,
  `PERF_RECORD_BPF_EVENT`) is not collected.
- **No liveness heartbeat.** `NotFiring` relies on the kernel's run counters,
  which are off by default.
- **Platform coverage.** Tested on x86-64 Debian 12 and Fedora 44, and on
  Ubuntu 24.04 for the BPF LSM scenarios only.
  Kernels built without `CONFIG_NETFILTER_NETLINK_HOOK`, such as Debian's cloud
  kernel, have only the memory view of netfilter hooks.
- **Catalog is small.** It covers Falco, Tetragon, Tracee, bpftrace, systemd,
  Cilium, Katran, iproute2, and huginn itself.

## Reporting security problems

Please don't open a public issue. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).

The test fixtures under `tests/vm/fixtures/bpf/` and `tests/vm/fixtures/kmod/`
are loaded into the kernel only by the test suite and are GPL-2.0-only, as the
kernel requires. They are not part of the `huginn` binary.

Built by [ERH Labs](https://erhlabs.com), makers of ERH Agent Monitor.
