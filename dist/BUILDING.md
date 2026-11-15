# Building huginn

## Standard debug build

```bash
cargo build
```

The binary lands at `target/debug/huginn`.

## Release build (glibc, dynamically linked)

```bash
cargo build --release
```

## Static release binary (musl, fully self-contained)

Install the musl target once:

```bash
rustup target add x86_64-unknown-linux-musl
# Fedora/RHEL: sudo dnf install musl-gcc musl-libc-static
# Debian/Ubuntu: sudo apt install musl-tools
```

Then build:

```bash
cargo build --release --target x86_64-unknown-linux-musl
```

The resulting `target/x86_64-unknown-linux-musl/release/huginn` has no
runtime dependencies and can be deployed to any x86-64 Linux system without
a Rust toolchain or glibc version constraints.

## RPM package

```bash
# Create the source tarball
git archive --prefix=huginn-0.0.1/ HEAD | gzip > huginn-0.0.1.tar.gz
cp huginn-0.0.1.tar.gz ~/rpmbuild/SOURCES/

# Build the RPM
rpmbuild -bb dist/huginn.spec
```

The RPM places the binary at `/usr/sbin/huginn` and the man page at
`/usr/share/man/man8/huginn.8.gz`.

## Cross-compilation notes

For aarch64 (e.g. Graviton):

```bash
rustup target add aarch64-unknown-linux-musl
# Install cross-linker: sudo apt install gcc-aarch64-linux-gnu
# Set linker in .cargo/config.toml:
#   [target.aarch64-unknown-linux-musl]
#   linker = "aarch64-linux-gnu-gcc"
cargo build --release --target aarch64-unknown-linux-musl
```

## Running tests as root

Several collectors and CLI tests require root:

```bash
sudo -E cargo test -p huginn-cli
```

The `-E` flag preserves the `CARGO_BIN_EXE_huginn` env var that test
harnesses set for integration tests.
