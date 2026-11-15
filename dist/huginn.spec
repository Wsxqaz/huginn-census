Name:           huginn
Version:        0.0.1
Release:        1%{?dist}
Summary:        Kernel hook census for Linux
License:        Apache-2.0
URL:            https://github.com/wsxqaz/huginn

# Source tarball produced by: git archive --prefix=huginn-%%{version}/ HEAD | gzip > huginn-%%{version}.tar.gz
Source0:        %{name}-%{version}.tar.gz

# Rust toolchain (Fedora/RHEL) or build it in a container with cargo available.
BuildRequires:  cargo >= 1.85
BuildRequires:  rust  >= 1.85

# No runtime Rust deps — static binary.
Requires:       (rpm-libs or dpkg)

%description
huginn enumerates every mechanism that can observe or alter execution in the
running Linux kernel: BPF programs, kernel modules, livepatch patches, ftrace
trampolines, kprobes, nfnetlink hooks, and fanotify listeners.

It reads from multiple independent kernel interfaces and flags hooks that
appear in some but not others (Inconsistent verdict), which is a strong signal
of evasion or tampering.

%prep
%autosetup

%build
# Build a static binary via musl for maximum portability.
# If musl target is not installed: rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl \
  --locked \
  --package huginn-cli

%install
install -Dm 0755 target/x86_64-unknown-linux-musl/release/huginn \
  %{buildroot}%{_sbindir}/huginn
install -Dm 0644 dist/huginn.8 \
  %{buildroot}%{_mandir}/man8/huginn.8

%files
%license LICENSE
%doc README.md
%{_sbindir}/huginn
%{_mandir}/man8/huginn.8*

%changelog
* Sat Nov 15 2026 Ryan Hasmatali <rhasmatali@erhlabs.com> - 0.0.1-1
- Initial package
