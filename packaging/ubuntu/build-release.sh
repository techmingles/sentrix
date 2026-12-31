#!/bin/sh
# Build a release tarball and checksum file for Sentinel on Ubuntu x86_64.
#
# Usage:
#   ./build-release.sh [OUTPUT_DIR]
#
# Produces in OUTPUT_DIR (default: ./dist):
#   sentinel-<version>-linux-x86_64.tar.gz
#   SHA256SUMS
#
# The archive contains the release binary, Ubuntu packaging scripts, the
# example configuration, and operator documentation. Builds use the committed
# Cargo.lock via `cargo build --release --locked`.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
OUTPUT_DIR="${1:-$REPO_ROOT/dist}"

case "$(uname -s)" in
    Linux) ;;
    *)
        echo "build-release.sh must run on Linux (native Ubuntu release host)" >&2
        exit 1
        ;;
esac

VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)
if [ -z "$VERSION" ]; then
    echo "could not determine package version from Cargo.toml" >&2
    exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
    x86_64) ARCH_LABEL=x86_64 ;;
    *)
        echo "unsupported architecture '$ARCH'; release builds target x86_64" >&2
        exit 1
        ;;
esac

(
    cd "$REPO_ROOT"
    cargo build --release --locked
)

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
PKG_DIR="$STAGE/sentinel-$VERSION"
mkdir -p "$PKG_DIR/packaging/ubuntu" "$PKG_DIR/config" "$PKG_DIR/docs/samples"

install -m 0755 "$REPO_ROOT/target/release/sentinel" "$PKG_DIR/sentinel"
install -m 0755 "$SCRIPT_DIR/install.sh" "$PKG_DIR/packaging/ubuntu/install.sh"
install -m 0755 "$SCRIPT_DIR/uninstall.sh" "$PKG_DIR/packaging/ubuntu/uninstall.sh"
install -m 0644 "$SCRIPT_DIR/sentinel.service" "$PKG_DIR/packaging/ubuntu/sentinel.service"
install -m 0644 "$SCRIPT_DIR/README.md" "$PKG_DIR/packaging/ubuntu/README.md"
install -m 0644 "$REPO_ROOT/config/config.example.toml" "$PKG_DIR/config/config.example.toml"
for doc in USER_GUIDE.md ADMIN_GUIDE.md TROUBLESHOOTING.md SUPPORTED_TELEMETRY.md PRIVACY.md RELEASE_NOTES.md; do
    if [ -f "$REPO_ROOT/docs/$doc" ]; then
        install -m 0644 "$REPO_ROOT/docs/$doc" "$PKG_DIR/docs/$doc"
    fi
done
if [ -f "$REPO_ROOT/docs/samples/sample-report.html" ]; then
    install -m 0644 "$REPO_ROOT/docs/samples/sample-report.html" "$PKG_DIR/docs/samples/sample-report.html"
fi

mkdir -p "$OUTPUT_DIR"
ARCHIVE_NAME="sentinel-$VERSION-linux-$ARCH_LABEL.tar.gz"
ARCHIVE_PATH="$OUTPUT_DIR/$ARCHIVE_NAME"
tar -C "$STAGE" -czf "$ARCHIVE_PATH" "sentinel-$VERSION"
(
    cd "$OUTPUT_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$ARCHIVE_NAME" > SHA256SUMS
    else
        shasum -a 256 "$ARCHIVE_NAME" > SHA256SUMS
    fi
)

echo "Built $ARCHIVE_PATH"
echo "Checksums: $OUTPUT_DIR/SHA256SUMS"
