#!/usr/bin/env bash
# Builds the release tool (native/release-tools) from this checkout and prints the path of the program.
#
#   script/build_release_tools.sh signer   # keygen, sign, verify and approval-key; links no network code
#   script/build_release_tools.sh full     # the same, with `attest`
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/native/release-tools"
KIND="${1:-}"
case "$KIND" in
    signer) features=(--no-default-features) ;;
    full) features=() ;;
    *) echo "usage: build_release_tools.sh signer|full" >&2; exit 2 ;;
esac

PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null || ! command -v rustup >/dev/null; then
    echo "error: Install rustup (https://rustup.rs) to build the release tool; its rust-toolchain.toml selects the compiler." >&2
    exit 1
fi
# fetch_sdk.py extracts with tarfile's data filter, which the system Python 3.9 lacks.
PYTHON=""
for candidate in ${TILDE_PYTHON:-} /opt/homebrew/opt/python@3.12/libexec/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do
    if command -v "$candidate" >/dev/null && "$candidate" -c 'import tarfile; tarfile.data_filter' 2>/dev/null; then
        PYTHON="$candidate"
        break
    fi
done
if [[ -z "$PYTHON" ]]; then
    echo "error: Install Python 3.12 (brew install python@3.12) to fetch the release tool's Tinfoil sources." >&2
    exit 1
fi
# Cargo reads the Tinfoil client's manifest for either kind.
"$PYTHON" "$ROOT/runner/rust/fetch_sdk.py" >&2

# A folder for each kind: both build a program of the same name.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$CRATE/target}/$KIND"
# From the crate's folder, where rustup reads the toolchain.
(cd "$CRATE" && cargo build --release --locked ${features[@]+"${features[@]}"}) >&2
echo "$CARGO_TARGET_DIR/release/release-tools"
