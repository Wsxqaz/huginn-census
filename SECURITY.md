# Security policy

huginn runs as root and reads kernel memory and every process's executable, so
a bug in how it handles what it reads can matter. Please report security
problems privately.

## Reporting a vulnerability

- Use GitHub's private vulnerability reporting: the **Security** tab of this
  repository, then **Report a vulnerability**.
- Or email **rhasmatali@erhlabs.com** with "huginn security" in the subject.

Please include the huginn version or commit, the kernel and distribution, and
the steps or input that trigger the problem. Don't open a public issue for a
security problem.

You'll get an acknowledgement within 3 working days. Fixes are released as
soon as they're ready, and the advisory credits the reporter unless they'd
rather not be named.

## Supported versions

huginn is pre-release (0.0.x). Only the latest commit on `master` gets security
fixes.

## Scope

In scope: anything that lets a process or file on the scanned host make huginn
hang, crash, exhaust memory, change kernel state, or report a hook as known or
explained when it isn't.

Out of scope: what huginn's documentation already lists as a known gap (see
"Known gaps" in the README), and attacks that need control of huginn's own
binary or command line.

## The test fixtures

`tests/vm/fixtures/` holds kernel modules and eBPF programs that hide
themselves the way rootkits do, so the test suite can check that huginn sees
them. Their hooks do nothing. They are built and loaded only inside disposable
test VMs; don't load them on a machine you care about.
