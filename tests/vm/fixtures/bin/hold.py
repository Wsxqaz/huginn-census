#!/usr/bin/env python3
"""Open a pinned BPF object, remove the pin, and hold the fd forever.

Leaves a program whose only reference is this process's fd table (source group C).
Usage: hold.py PIN_PATH PIDFILE
"""

import ctypes
import os
import sys
import time

SYS_BPF = 321  # x86_64
BPF_OBJ_GET = 7

pin, pidfile = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
path = ctypes.create_string_buffer(pin.encode())
# union bpf_attr for BPF_OBJ_GET: u64 pathname; u32 bpf_fd; u32 file_flags
attr = (ctypes.c_uint64 * 2)(ctypes.addressof(path), 0)
fd = libc.syscall(SYS_BPF, BPF_OBJ_GET, ctypes.byref(attr), ctypes.sizeof(attr))
if fd < 0:
    sys.exit(f"BPF_OBJ_GET {pin}: {os.strerror(ctypes.get_errno())}")
os.unlink(pin)
with open(pidfile, "w") as f:
    f.write(str(os.getpid()))
while True:
    time.sleep(3600)
