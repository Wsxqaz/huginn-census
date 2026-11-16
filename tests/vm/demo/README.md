# Demos

Each recording boots the same disposable VM the test suite uses and tells one
detection scenario in three beats:

1. plant the hook;
2. show the stock tool that *should* list it being blind to it (`lsmod`,
   `kprobes/list`, `bpftool`, `/sys/kernel/livepatch`, …);
3. `huginn scan | grep Inconsistent` flags it, and `huginn explain` names the
   reason and the sources that disagree.

Regenerate with [`../demo.py`](../demo.py) (needs [`agg`](https://github.com/asciinema/agg)
on `PATH` for the GIFs):

```bash
tests/vm/demo.py                 # every scenario below
tests/vm/demo.py -s kmod-hidden  # one
tests/vm/demo.py --no-gif        # .cast only
```

Play a recording with `asciinema play <name>.cast`, or watch the `.gif`.

| Scenario | What it plants | Caught as |
| --- | --- | --- |
| `kmod-hidden` | a module that unlinks itself, then hooks ftrace, kprobe, tracepoint, LSM, notifiers and netfilter | the module missing from `/proc/modules` and every hook's code `UnbackedCode` |
| `ftrace-hidden` | an ftrace hook spliced out of `ftrace_ops_list`, site left patched | patched in `enabled_functions` with no `ftrace_ops` covering it |
| `kprobe-hidden` | a kprobe suppressed from `kprobes/list` | still in `kprobe_table` and `dynamic_events` |
| `nf-hidden` | a netfilter hook dropped from the `nfnetlink_hook` dump | still in the namespace's hook table |
| `nf-patch` | a netfilter hook entry rewritten in place | the entry's function differs from its `nf_hook_ops` |
| `bpf-hidden` | a held bpf prog removed from `prog_idr` | still in kallsyms and held by an fd |
| `lsm` | a free LSM static-call slot taken and turned on | an active slot no LSM claims |
| `tracepoint` | a tracepoint static call redirected with no probe | the call target matches neither a probe nor the iterator |
| `livepatch-hidden` | a livepatch that deleted its sysfs entry | still on `klp_patches` |
