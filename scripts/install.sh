#!/bin/bash
# Optional installer for the latest GitHub release. Run from a trusted checkout.
# This script does not verify digests. See README.md for manual SHA-256 verification.

set -euo pipefail

# Configuration
REPO="lucientong/wormhole"
BINARY_NAME="wormhole"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
TMP_DIR=""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m' # No Color

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

# Detect OS and Architecture
detect_platform() {
    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    ARCH="$(uname -m)"

    case "$ARCH" in
        x86_64|amd64)
            ARCH="amd64"
            ARCHIVE_ARCH="x86_64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            ARCHIVE_ARCH="arm64"
            ;;
        *)
            echo -e "${RED}Unsupported architecture: $ARCH${NC}"
            exit 1
            ;;
    esac

    case "$OS" in
        linux)
            OS="linux"
            ARCHIVE_EXT="tar.gz"
            ;;
        darwin)
            OS="darwin"
            ARCHIVE_EXT="tar.gz"
            ;;
        mingw*|msys*|cygwin*)
            OS="windows"
            ARCHIVE_EXT="zip"
            ;;
        *)
            echo -e "${RED}Unsupported OS: $OS${NC}"
            exit 1
            ;;
    esac

    PLATFORM="${OS}-${ARCH}"
    echo -e "${GREEN}Detected platform: $PLATFORM${NC}"
}

# Fetch a URL to a destination file using curl or wget
download_file() {
    local url="$1"
    local dest="$2"

    if command -v curl &> /dev/null; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget &> /dev/null; then
        wget -q "$url" -O "$dest"
    else
        echo -e "${RED}Neither curl nor wget found. Please install one of them.${NC}"
        exit 1
    fi
}

# Get the latest release version
get_latest_version() {
    echo -e "${YELLOW}Fetching latest version...${NC}"
    if command -v curl &> /dev/null; then
        VERSION=$(curl -fsSI "https://github.com/${REPO}/releases/latest" | grep -i "^location:" | sed 's/.*tag\///' | tr -d '\r\n' || true)
    elif command -v wget &> /dev/null; then
        VERSION=$(wget -qS --spider "https://github.com/${REPO}/releases/latest" 2>&1 | grep -i "location:" | tail -n 1 | sed 's/.*tag\///' | tr -d '\r\n' || true)
    else
        echo -e "${RED}Neither curl nor wget found. Please install one of them.${NC}"
        exit 1
    fi

    if [ -z "$VERSION" ]; then
        echo -e "${RED}Failed to get latest version${NC}"
        exit 1
    fi

    VERSION_NO_V="${VERSION#v}"
    echo -e "${GREEN}Latest version: $VERSION${NC}"
}

# Download and install
install() {
    TMP_DIR=$(mktemp -d)
    local bin_file="$BINARY_NAME"
    if [ "$OS" = "windows" ]; then
        bin_file="${BINARY_NAME}.exe"
    fi

    # Match .goreleaser.yml archive naming: wormhole_<version>_<os>_<arch>.(tar.gz|zip)
    local archive_name="${BINARY_NAME}_${VERSION_NO_V}_${OS}_${ARCHIVE_ARCH}.${ARCHIVE_EXT}"
    local archive_url="https://github.com/${REPO}/releases/download/${VERSION}/${archive_name}"
    local archive_path="$TMP_DIR/$archive_name"
    local tmp_bin="$TMP_DIR/$bin_file"

    echo -e "${YELLOW}Downloading archive from: $archive_url${NC}"
    if download_file "$archive_url" "$archive_path" && [ -s "$archive_path" ]; then
        if [ "$ARCHIVE_EXT" = "zip" ]; then
            if ! command -v unzip &> /dev/null; then
                echo -e "${RED}unzip is required to extract $archive_name${NC}"
                exit 1
            fi
            unzip -qo "$archive_path" "$bin_file" -d "$TMP_DIR"
        else
            tar -xzf "$archive_path" -C "$TMP_DIR" "$bin_file"
        fi
    else
        # Fallback to raw binary asset naming.
        local raw_url="https://github.com/${REPO}/releases/download/${VERSION}/${BINARY_NAME}-${PLATFORM}"
        if [ "$OS" = "windows" ]; then
            raw_url="${raw_url}.exe"
        fi
        echo -e "${YELLOW}Archive unavailable, falling back to raw binary: $raw_url${NC}"
        download_file "$raw_url" "$tmp_bin"
    fi

    # Verify extracted/downloaded binary is present and non-empty
    if [ ! -f "$tmp_bin" ] || [ ! -s "$tmp_bin" ]; then
        echo -e "${RED}Download failed or binary is empty${NC}"
        exit 1
    fi

    # Make executable
    chmod +x "$tmp_bin"

    # Install
    echo -e "${YELLOW}Installing to $INSTALL_DIR...${NC}"
    mkdir -p "$INSTALL_DIR" 2>/dev/null || true

    if [ -w "$INSTALL_DIR" ]; then
        mv "$tmp_bin" "$INSTALL_DIR/$bin_file"
    else
        echo -e "${YELLOW}Requesting sudo permission to install to $INSTALL_DIR${NC}"
        sudo mv "$tmp_bin" "$INSTALL_DIR/$bin_file"
    fi

    echo -e "${GREEN}✓ Wormhole $VERSION installed successfully!${NC}"
    echo ""
    echo "Get started:"
    echo "  wormhole --help           # Show help"
    echo "  wormhole 8080             # Expose local port 8080"
    echo "  wormhole server           # Start as server"
}

# Main
main() {
    echo ""
    echo "  🕳️  Wormhole Installer"
    echo ""

    detect_platform
    get_latest_version
    install
}

main "$@"
