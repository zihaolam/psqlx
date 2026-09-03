#!/usr/bin/env bash
#
# Install psqlx from a GitHub release. Run `install.sh --help` for the options.

set -euo pipefail

REPO="${PSQLX_REPO:-zihaolam/psqlx}"
BIN="psqlx"

VERSION="${PSQLX_VERSION:-}"
INSTALL_DIR="${PSQLX_INSTALL_DIR:-$HOME/.local/bin}"
NO_VERIFY="${PSQLX_NO_VERIFY:-}"

TMPDIR_SELF=""

info() { printf '%s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# Must end in a zero status: bash takes the exit trap's result as the script's.
cleanup() {
  if [ -n "$TMPDIR_SELF" ]; then rm -rf "$TMPDIR_SELF"; fi
  return 0
}
trap cleanup EXIT

# Kept inline rather than read back from $0, which is not a readable path when
# this script is piped into bash.
usage() {
  cat <<EOF
Install psqlx from a GitHub release.

  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | bash

Options, as flags or environment variables:

  --version <tag>   PSQLX_VERSION       release tag, e.g. v0.1.0 (default: latest)
  --bin-dir <dir>   PSQLX_INSTALL_DIR   install directory (default: ~/.local/bin)
  --no-verify       PSQLX_NO_VERIFY=1   skip the SHA256 checksum check

When piping to bash, pass flags after \`-s --\`:

  curl -fsSL .../install.sh | bash -s -- --version v0.1.0
EOF
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:-}"; [ -n "$VERSION" ] || die "--version needs a tag"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --bin-dir) INSTALL_DIR="${2:-}"; [ -n "$INSTALL_DIR" ] || die "--bin-dir needs a path"; shift 2 ;;
    --bin-dir=*) INSTALL_DIR="${1#*=}"; shift ;;
    --no-verify) NO_VERIFY=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

# Which prebuilt binary this machine wants.
detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        x86_64)        echo "x86_64-apple-darwin" ;;
        *) die "unsupported macOS architecture: $arch" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64)  echo "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
        *) die "unsupported Linux architecture: $arch" ;;
      esac
      ;;
    *)
      die "no prebuilt binary for $os. Build from source: cargo install --git https://github.com/$REPO"
      ;;
  esac
}

download() { # url dest
  if have curl; then
    curl -fsSL --retry 3 --retry-delay 1 -o "$2" "$1"
  elif have wget; then
    wget -q -O "$2" "$1"
  else
    die "need curl or wget"
  fi
}

# The /releases/latest redirect names the tag, and costs no API rate limit.
latest_tag() {
  local tag url
  if have curl; then
    if ! url="$(curl -fsSL --retry 3 -o /dev/null -w '%{url_effective}' \
      "https://github.com/$REPO/releases/latest")"; then
      die "could not reach GitHub to resolve the latest release of $REPO"
    fi
    # With no published releases the redirect lands on /releases, not a tag.
    case "$url" in
      */releases/tag/*) tag="${url##*/}" ;;
      *) die "$REPO has no published releases yet. Build from source: cargo install --git https://github.com/$REPO" ;;
    esac
  else
    tag="$(download "https://api.github.com/repos/$REPO/releases/latest" /dev/stdout \
      | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name" *: *"([^"]+)".*/\1/')"
  fi
  [ -n "$tag" ] && [ "$tag" != "latest" ] || die "could not resolve the latest release of $REPO"
  printf '%s\n' "$tag"
}

sha256_of() { # file
  if have sha256sum; then sha256sum "$1" | awk '{print $1}'
  elif have shasum;  then shasum -a 256 "$1" | awk '{print $1}'
  else return 1
  fi
}

verify() { # dir archive_name
  if [ -n "$NO_VERIFY" ]; then
    warn "skipping checksum verification"
    return 0
  fi
  local actual expected
  if ! actual="$(sha256_of "$1/$2")"; then
    warn "no sha256sum or shasum on this system, skipping checksum verification"
    return 0
  fi
  expected="$(awk -v f="$2" '$2 == f || $2 == "*" f {print $1}' "$1/SHA256SUMS")"
  [ -n "$expected" ] || die "$2 is not listed in SHA256SUMS"
  [ "$actual" = "$expected" ] || die "checksum mismatch for $2
  expected $expected
  actual   $actual"
  info "Checksum OK."
}

main() {
  local target tag asset base

  target="$(detect_target)"
  tag="${VERSION:-$(latest_tag)}"
  case "$tag" in v*) ;; *) tag="v$tag" ;; esac

  asset="${BIN}-${tag}-${target}.tar.gz"
  base="https://github.com/$REPO/releases/download/$tag"

  info "Installing $BIN $tag ($target)"

  TMPDIR_SELF="$(mktemp -d)"
  download "$base/$asset" "$TMPDIR_SELF/$asset" \
    || die "no release asset $asset — check https://github.com/$REPO/releases/tag/$tag"
  if [ -z "$NO_VERIFY" ]; then
    download "$base/SHA256SUMS" "$TMPDIR_SELF/SHA256SUMS" \
      || die "could not download SHA256SUMS (use --no-verify to skip)"
  fi
  verify "$TMPDIR_SELF" "$asset"

  tar -xzf "$TMPDIR_SELF/$asset" -C "$TMPDIR_SELF"
  [ -f "$TMPDIR_SELF/$BIN" ] || die "archive did not contain a $BIN binary"
  chmod +x "$TMPDIR_SELF/$BIN"

  # Fall back to sudo only when the destination genuinely is not writable,
  # which is the usual case for /usr/local/bin.
  local sudo=""
  if ! mkdir -p "$INSTALL_DIR" 2>/dev/null || [ ! -w "$INSTALL_DIR" ]; then
    if have sudo; then
      sudo="sudo"
      info "$INSTALL_DIR needs elevated permissions."
      $sudo mkdir -p "$INSTALL_DIR" || die "could not create $INSTALL_DIR"
    else
      die "cannot write to $INSTALL_DIR. Re-run with --bin-dir <dir> pointing somewhere writable."
    fi
  fi
  $sudo install -m 0755 "$TMPDIR_SELF/$BIN" "$INSTALL_DIR/$BIN"

  info "Installed $INSTALL_DIR/$BIN"
  "$INSTALL_DIR/$BIN" --version >&2 || true

  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *)
      info ""
      info "$INSTALL_DIR is not on your PATH. Add it:"
      info "  echo 'export PATH=\"$INSTALL_DIR:\$PATH\"' >> ~/.zshrc && exec zsh"
      ;;
  esac
}

main
