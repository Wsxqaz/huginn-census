# huginn catalog

Each `.yaml` file under `entries/` describes one known product that installs
kernel hooks.  When huginn finds a hook matching any entry the verdict becomes
`Known` instead of `Explained` or `Unexplained`.

## Schema

```yaml
# Required
name: "Human-readable product name"
vendor: "Vendor / project shown in output"

# Optional
prog_name_prefixes:  # BPF program name prefixes (case-insensitive)
  - "prefix"
exe_paths:           # Exact paths of the product's executables
  - "/usr/bin/product"
packages:            # Exact RPM or dpkg package names
  - "pkg-name"
```

## Matching

What a hook's loader chooses for itself counts only where choosing it takes
privileges the loader would need anyway.

- **A hook a process holds** is matched by that process, never by the
  program's name. The process must run in huginn's user namespace, and
  either its executable (read from `/proc/<pid>/exe`) is one of `exe_paths`
  exactly, or the executable is in huginn's mount namespace and its package
  is one of `packages` (or a sub-package, `name-<anything>`). An agent in a
  privileged container is matched by its exact path; a process in a user
  namespace of its own never is.
- **A BPF program no process holds** (pinned, or kept alive by an
  attachment) may be matched by a `prog_name_prefixes` prefix: leaving a
  program loaded with no holder takes host privileges. Such a hook's
  `known_by` prop says `program name`; others say `executable` or `package`.
- **Kernel modules** are matched only by package, and only when the loaded
  module is the packaged file: a module named after a packaged one but built
  out of tree, unsigned where the file is signed, or with another
  `srcversion` gets no package (`module_file_mismatch` says why).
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
