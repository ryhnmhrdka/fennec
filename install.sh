#!/usr/bin/env bash
set -euo pipefail

REPO="ryhnmhrdka/fennec"
BINARY_NAME="fennec"
VERSION="${FENNEC_VERSION:-latest}"
INSTALL_DIR="${FENNEC_INSTALL_DIR:-}"
FROM_SOURCE=0

for arg in "$@"; do
  case "$arg" in
    --from-source)
      FROM_SOURCE=1
      ;;
    --help|-h)
      cat <<EOF
Fennec installer

Usage:
  curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | bash
  ./install.sh [--from-source]

Environment variables:
  FENNEC_VERSION       Release tag to install (default: latest)
  FENNEC_INSTALL_DIR   Target directory (default: /usr/local/bin or ~/.local/bin)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

detect_os() {
  local os
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$os" in
    linux|darwin) echo "$os" ;;
    *)
      echo "Unsupported OS: $os" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "Unsupported architecture: $arch" >&2
      exit 1
      ;;
  esac
}

resolve_install_dir() {
  if [[ -n "$INSTALL_DIR" ]]; then
    echo "$INSTALL_DIR"
    return
  fi
  if [[ -w "/usr/local/bin" ]] || command -v sudo >/dev/null 2>&1; then
    echo "/usr/local/bin"
  else
    echo "${HOME}/.local/bin"
  fi
}

install_binary() {
  local src="$1"
  local dest_dir="$2"
  local dest="${dest_dir}/${BINARY_NAME}"

  mkdir -p "$dest_dir" 2>/dev/null || true
  if [[ -w "$dest_dir" ]]; then
    install -m 0755 "$src" "$dest"
  elif command -v sudo >/dev/null 2>&1; then
    sudo mkdir -p "$dest_dir"
    sudo install -m 0755 "$src" "$dest"
  else
    dest_dir="${HOME}/.local/bin"
    dest="${dest_dir}/${BINARY_NAME}"
    mkdir -p "$dest_dir"
    install -m 0755 "$src" "$dest"
  fi
  echo "$dest"
}

install_from_release() {
  local os="$1"
  local arch="$2"
  local tmp_dir="$3"
  local asset="${BINARY_NAME}_${os}_${arch}.tar.gz"
  local url

  if [[ "$VERSION" == "latest" ]]; then
    url="https://github.com/${REPO}/releases/latest/download/${asset}"
  else
    url="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
  fi

  echo "Downloading ${BINARY_NAME} (${os}/${arch}) from ${url}..."
  if ! curl -fsSL "$url" -o "${tmp_dir}/${asset}"; then
    return 1
  fi

  tar -xzf "${tmp_dir}/${asset}" -C "$tmp_dir"
  if [[ ! -f "${tmp_dir}/${BINARY_NAME}" ]]; then
    return 1
  fi
  return 0
}

install_from_source() {
  local tmp_dir="$1"
  if ! command -v go >/dev/null 2>&1; then
    echo "Go is required to build from source, but 'go' was not found in PATH." >&2
    exit 1
  fi

  if [[ -f "go.mod" ]] && grep -q "github.com/${REPO}" go.mod; then
    echo "Building ${BINARY_NAME} from local source..."
    go build -o "${tmp_dir}/${BINARY_NAME}" ./cmd/fennec
    return 0
  fi

  echo "Building ${BINARY_NAME} from GitHub source via go build..."
  local clone_dir="${tmp_dir}/src"
  if command -v git >/dev/null 2>&1; then
    git clone --depth 1 "https://github.com/${REPO}.git" "$clone_dir"
    (cd "$clone_dir" && go build -o "${tmp_dir}/${BINARY_NAME}" ./cmd/fennec)
  else
    GOBIN="$tmp_dir" go install "github.com/${REPO}/cmd/fennec@latest"
  fi
}

main() {
  local os arch dest_dir tmp_dir installed_path
  os="$(detect_os)"
  arch="$(detect_arch)"
  dest_dir="$(resolve_install_dir)"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT

  if [[ "$FROM_SOURCE" -eq 0 ]]; then
    if ! install_from_release "$os" "$arch" "$tmp_dir"; then
      echo "No prebuilt release found for ${os}/${arch}; falling back to building from source..."
      install_from_source "$tmp_dir"
    fi
  else
    install_from_source "$tmp_dir"
  fi

  installed_path="$(install_binary "${tmp_dir}/${BINARY_NAME}" "$dest_dir")"
  echo "Installed ${BINARY_NAME} to ${installed_path}"

  if command -v "$BINARY_NAME" >/dev/null 2>&1; then
    "$BINARY_NAME" version
  else
    echo "Add $(dirname "$installed_path") to your PATH to run '${BINARY_NAME}' from anywhere."
    "$installed_path" version
  fi
}

main "$@"

