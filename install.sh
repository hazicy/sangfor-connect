#!/bin/sh
# Keep execution at the end so a truncated curl response cannot start an install.
install_sconnect() (
    set -eu
    case "$(uname -s)" in
        Darwin) os=darwin ;;
        Linux) os=linux ;;
        *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch=amd64 ;;
        arm64|aarch64) arch=arm64 ;;
        *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1 ;;
    esac
    for tool in curl unzip mktemp; do
        command -v "$tool" >/dev/null || { echo "Please install $tool first." >&2; exit 1; }
    done

    dir=${SCONNECT_INSTALL_DIR:-"$HOME/.local/bin"}
    target="$dir/sconnect"
    mkdir -p "$dir"
    if [ -d "$target" ]; then
        echo "$target is a directory" >&2
        exit 1
    fi
    tmp=$(mktemp -d "$dir/.sconnect.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    url=https://github.com/hazicy/sangfor-connect/releases/latest/download
    echo "Downloading sconnect for $os/$arch..."
    curl -fsSL --proto '=https' --retry 3 "$url/sconnect-$os-$arch.zip" -o "$tmp/release.zip"
    unzip -p "$tmp/release.zip" sconnect > "$tmp/sconnect"
    test -s "$tmp/sconnect" || { echo "Empty executable" >&2; exit 1; }
    chmod 755 "$tmp/sconnect"
    mv -f "$tmp/sconnect" "$target"
    echo "Installed $target"
    if [ "$(command -v sconnect || true)" != "$target" ]; then
        echo "Put $dir first in PATH, or run $target directly."
    fi
)
install_sconnect
