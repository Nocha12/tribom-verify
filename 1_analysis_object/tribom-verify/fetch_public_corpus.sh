#!/usr/bin/env bash
set -euo pipefail
OUT_DIR="${1:-./corpus}"
mkdir -p "$OUT_DIR"

echo "[TriBOM-Verify] Fetching public OpenWrt rootfs images & TFLite Micro models into $OUT_DIR"

curl -fsSL -o "$OUT_DIR/openwrt-23.05.5-x86-64-rootfs.tar.gz" \
  "https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-rootfs.tar.gz"
curl -fsSL -o "$OUT_DIR/openwrt-22.03.7-x86-64-rootfs.tar.gz" \
  "https://downloads.openwrt.org/releases/22.03.7/targets/x86/64/openwrt-22.03.7-x86-64-rootfs.tar.gz"
curl -fsSL -o "$OUT_DIR/openwrt-21.02.7-x86-64-rootfs.tar.gz" \
  "https://downloads.openwrt.org/releases/21.02.7/targets/x86/64/openwrt-21.02.7-x86-64-rootfs.tar.gz"

echo "[TriBOM-Verify] Generating sha256 checksums..."
(cd "$OUT_DIR" && shasum -a 256 *.tar.gz > SHA256SUMS.txt 2>/dev/null || sha256sum *.tar.gz > SHA256SUMS.txt)
echo "[TriBOM-Verify] Done."
