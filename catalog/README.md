# huginn catalog

Each `.yaml` file under `entries/` describes one known product that installs
kernel hooks.  When huginn finds a hook matching any entry the verdict becomes
`Known` instead of `Explained` or `Unexplained`.

## Schema

```yaml
# Required
name: "Human-readable product name"
vendor: "Vendor / project shown in output"

# Optional — any one field matching is sufficient for a Known verdict.
prog_name_pats:   # BPF prog-name substrings (case-insensitive)
  - "pattern"
exe_substrings:   # Substrings of the executable path (case-sensitive)
  - "/path/fragment"
pkg_prefixes:     # Prefixes of the RPM or dpkg package name
  - "pkg-name"
```

## Notes

- `prog_name_pats` match against the 15-byte BPF prog name from
  `BPF_PROG_GET_INFO_BY_FD` (group A) and the module name for
  `KernelModule` class hooks.
- `exe_substrings` match against the resolved exe path from
  `/proc/<pid>/exe`; the path is never empty (deleted exes keep their path
  with the `DeletedExe` flag set).
- `pkg_prefixes` match against the first word returned by `rpm -qf` or
  `dpkg-query -S`.
- Entries are evaluated in order; first match wins.

## Adding entries

1. Copy an existing `.yaml` file and adjust the fields.
2. Mirror the entry in `huginn-core/src/catalog.rs` `CATALOG` constant
   (until a build-script codegen step generates it automatically).

## The kernel's own programs

Some BPF programs are loaded by the kernel itself, and no process holds them
(HID-BPF's `hid_tail_call` on 6.3-6.10, bpf_preload's `dump_bpf_map` and
`dump_bpf_prog` iterators). They have no executable or package to match, so
they are listed in `KERNEL_PROGS` in `huginn-core/src/catalog.rs` instead, by
name, program type and the kernel function they attach to (resolved from
`attach_btf_id` in the kernel's BTF). All three must match, no process
may hold the program, and it must be the only program in the scan that
matches: the kernel loads one of each, so with a copy beside it neither is
known.
