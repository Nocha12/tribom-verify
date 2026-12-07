# Stage 1: Analysis Object (`tribom-verify`)

This stage prepares IoT firmware artifacts and their declared BOMs (CycloneDX 1.5/1.6 unified SBOM + CBOM + ML-BOM, or SPDX 2.3/3.0 JSON) for downstream preprocessing and cross-BOM verification.

## Supported Input Formats

- Unpacked firmware root filesystem directory (`--firmware /path/to/rootfs`)
- Compressed rootfs archives (`.tar`, `.tar.gz`, `.tgz`, `.tar.xz`, `.zip`) — extracted with ZipSlip/TarSlip and symlink-escape protection
- SquashFS firmware images (`.squashfs`, `.sqsh`, `.bin`) when `unsquashfs` is available
- Encrypted / high-entropy firmware images (Shannon entropy > 7.85 bits/byte) — explicitly classified as `UNVERIFIABLE` (rule `U1`) instead of silently returning zero findings

## Sample Fixture & Public Corpus

```bash
# Build a deterministic synthetic IoT camera/router fixture with intentional SBOM/CBOM/AI-BOM/Cross-BOM defects
python3 1_analysis_object/tribom-verify/build_sample_fixture.py --out /tmp/tribom_sample

# Fetch real public OpenWrt rootfs tarballs + TFLite Micro edge models
bash 1_analysis_object/tribom-verify/fetch_public_corpus.sh /tmp/tribom_corpus
```
