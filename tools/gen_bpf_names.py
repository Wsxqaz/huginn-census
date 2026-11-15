#!/usr/bin/env python3
"""Generate huginn-collectors/src/bpf/names.rs from a kernel's include/uapi/linux/bpf.h.

Usage: gen_bpf_names.py <path-to-bpf.h> <kernel-tag>
e.g.   git -C <linux checkout> show v7.1:include/uapi/linux/bpf.h > /tmp/bpf.h
       tools/gen_bpf_names.py /tmp/bpf.h v7.1 > huginn-collectors/src/bpf/names.rs
"""
import re
import sys

ENUMS = [
    # (C enum, prefix to strip, Rust fn name)
    ("bpf_prog_type", "BPF_PROG_TYPE_", "prog_type"),
    ("bpf_attach_type", "BPF_", "attach_type"),
    ("bpf_link_type", "BPF_LINK_TYPE_", "link_type"),
    ("bpf_perf_event_type", "BPF_PERF_EVENT_", "perf_event_type"),
]


def parse_enum(src, name):
    m = re.search(r"enum " + name + r"\s*\{(.*?)\n\};", src, re.S)
    if not m:
        sys.exit(f"enum {name} not found")
    body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
    values, n = [], -1
    for line in body.split("\n"):
        line = line.split("//")[0].strip().rstrip(",")
        if not line or line.startswith(("#", "__MAX", "MAX_")):
            continue
        mm = re.match(r"(\w+)\s*(?:=\s*(\w+))?$", line)
        if not mm:
            continue
        key, val = mm.groups()
        if val is None:
            n += 1
        elif val.isdigit():
            n = int(val)
        else:
            n = dict(values)[val]
        values.append((key, n))
    return values


def main():
    path, tag = sys.argv[1], sys.argv[2]
    src = open(path).read()
    out = [
        f"//! BPF enum names, generated from include/uapi/linux/bpf.h at {tag}",
        "//! by tools/gen_bpf_names.py. Do not edit by hand; regenerate on kernel drift.",
        "",
    ]
    for cname, prefix, fn in ENUMS:
        out.append(f"/// `enum {cname}` value to its lowercase name without `{prefix}`.")
        out.append(f"pub fn {fn}(v: u32) -> Option<&'static str> {{")
        out.append("    Some(match v {")
        seen = set()
        for key, n in parse_enum(src, cname):
            if n in seen:  # aliases keep the first name
                continue
            seen.add(n)
            out.append(f'        {n} => "{key.removeprefix(prefix).lower()}",')
        out.append("        _ => return None,")
        out.append("    })")
        out.append("}")
        out.append("")
    print("\n".join(out).rstrip())


if __name__ == "__main__":
    main()
