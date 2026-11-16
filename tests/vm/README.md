# VM end-to-end tests

Each scenario boots a clean distro cloud image under qemu/KVM on a throwaway
disk, copies the static `huginn` binary and the scenario files in over SSH,
creates known kernel hooks, runs `huginn scan --json`, and checks the report
against the scenario's `expect.json`. Nothing runs on, or changes, the host
kernel.

```bash
tests/vm/run.py                          # every distro x every scenario
tests/vm/run.py -d debian12 -s bpf-held  # one box
tests/vm/run.py --keep                   # keep guest disks for poking at
```

Needs: access to `/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `genisoimage`,
`ssh`/`scp`, `clang`, and the `x86_64-unknown-linux-musl` Rust target. No
root, no libvirt.

## How a run works

1. **Build** the static musl `huginn` and the BPF fixtures on the host into
   `out/<run>/stage/`.
2. **Images.** The first time a distro is used, its official cloud image is
   downloaded to `~/.cache/huginn-vmtest/images/` and checked against the
   distro's published checksum. It is then provisioned once with the test
   tooling (`bpftool`, `bpftrace`, `python3`, `gcc`, `make`, headers for the
   image's own kernel, and on Fedora `nftables`) into a read-only "golden"
   image. Test kernel modules in `fixtures/kmod` are built inside the guest.
   Changing a distro's entry in `run.py` builds a new golden image.
3. **Boot.** Each scenario gets a copy-on-write disk on top of the golden
   image, a fresh SSH key, and a new cloud-init instance ID. The guest uses
   qemu's built-in user networking; SSH is forwarded to a random localhost port.
4. **Run.** `scp` the stage and scenario dir to `/opt/huginn-test`, run
   `setup.sh` as root, then `huginn scan --json`.
5. **Collect.** `report.json`, `summary.txt`, `dmesg.txt`, `setup.log`, and the
   serial console log land in `out/<run>/<distro>-<scenario>/`.
6. **Tear down.** Power off and delete the disk (unless `--keep`).

## Writing a scenario

`scenarios/<name>/setup.sh` runs as root with `bash -eux` from
`/opt/huginn-test` (so `bpf/*.o`, `bin/*` and `huginn` are relative paths).

`scenarios/<name>/expect.json`:

| Key | Default | Meaning |
|---|---|---|
| `require_collectors` | all core collectors | must not appear in `skipped` |
| `forbid_verdicts` | `["inconsistent"]` | no hook may have these verdicts |
| `hooks` | `[]` | list of `{desc, match, expect}` |
| `allow_gaps` | `[]` | substrings of partial-coverage gaps that are expected |
| `only_distros` | all | run this scenario only on these distros |

A collector that reports `failed:` is always a test failure, and so is a scan
that causes the kernel to load a module (huginn is read-only). A distro's
`allowed_skips` in `run.py` lists collectors its kernel legitimately can't run,
with the text the skip reason must contain.

`match` picks hooks by `class`, `ref_kind`, `ref_value`, and `raw` (key/value
pairs that at least one observation's raw data must contain). At least one
matching hook must satisfy every `expect` key: `groups_include`,
`groups_exclude`, `sources_include`, `sources_exclude`, `observations_include` (raw subsets that
must each match some observation), `observations_exclude` (raw subsets no
observation may match), `verdict_in`, `flags_include`,
`flags_exclude`, `owner_exe_contains`, `owner_package`.

## Demos

[`demo.py`](demo.py) records an asciinema cast of each detection scenario —
planting the hooks, then `huginn scan` catching them — into
[`demo/`](demo/README.md). See that directory's README for the list and how to
regenerate.
