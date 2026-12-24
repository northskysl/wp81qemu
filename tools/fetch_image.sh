#!/usr/bin/env bash
# Fetch the WP 8.1 Update 1 emulator VHD (flash.update1.vhd) from Microsoft's
# official SDK ISO, on Linux, without a Windows host.
#
# This DOWNLOADS NOTHING FROM THIS PROJECT. It fetches the Windows Phone 8.1
# SDK Update 1 ISO straight from Microsoft's own server and extracts one file
# from your own copy, for interoperability / preservation use. It redistributes
# no Microsoft binaries. You must have the right to use the SDK and must comply
# with Microsoft's license terms for it; pass --accept-license to confirm.
#
# usage: ./tools/fetch_image.sh [options]
#   --out FILE         where to write the VHD (default: <repo>/flash.update1.vhd)
#   --iso FILE         use an ISO you already have instead of downloading
#   --sha256 HEX       verify the ISO against this SHA-256 before extracting
#   --accept-license   confirm you accept Microsoft's SDK license (required,
#                      unless you answer the interactive prompt)
#   --keep-iso         keep the downloaded ISO afterwards (default: delete it
#                      only if this script downloaded it; a --iso you supplied
#                      is never deleted)
#   -h, --help         show this help
#
# Needs: curl (or wget), 7z (p7zip ≥ 16), sha256sum. No Windows, no mounting,
# no root.

set -euo pipefail

ISO_URL="https://download.microsoft.com/download/E/7/D/E7D9744A-06A6-46FB-AEA4-50FAAEC6CE73/windowsphone81sdkupdate1.iso"
# Known-good ISO SHA-256 (Microsoft release dated 2025-02-13), for reference;
# pass it as --sha256 to verify. Not enforced automatically, in case Microsoft
# re-releases the ISO under the same URL.
ISO_SHA256_KNOWN="ce5cba83133aa71c58353fd9e34ae143555adf78cb200f7ec77217a77b5d244d"
VHD_NAME="flash.update1.vhd"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/$VHD_NAME"
ISO=""
WANT_SHA=""
ACCEPT=0
KEEP_ISO=0
DOWNLOADED_ISO=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)            OUT="$2"; shift 2 ;;
        --iso)            ISO="$2"; shift 2 ;;
        --sha256)         WANT_SHA="${2,,}"; shift 2 ;;
        --accept-license) ACCEPT=1; shift ;;
        --keep-iso)       KEEP_ISO=1; shift ;;
        -h|--help)        sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
done

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"; }

need 7z
need sha256sum
DL=""
command -v curl >/dev/null 2>&1 && DL=curl
[[ -z "$DL" ]] && command -v wget >/dev/null 2>&1 && DL=wget
[[ -z "$DL" ]] && die "need curl or wget to download (or pass --iso)"

# --- license gate -----------------------------------------------------------
cat >&2 <<'EOF'
------------------------------------------------------------------------------
This downloads the Windows Phone 8.1 SDK Update 1 ISO from Microsoft's official
server and extracts the emulator VHD from YOUR copy. The SDK and its images are
Microsoft property, licensed under Microsoft's terms. This project ships no
Microsoft binaries and redistributes nothing. Use only if you have the right to
use the SDK, and comply with its license. There is no stable public URL for the
EULA; it is presented by the SDK installer. If the ISO happens to carry a loose
license file, this script saves it next to the VHD as flash.update1.vhd.license.*
(the WP 8.1 SDK does not, so expect "no license file found").
------------------------------------------------------------------------------
EOF
if [[ $ACCEPT -ne 1 ]]; then
    read -r -p "Do you accept Microsoft's SDK license terms? [y/N] " ans
    [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]] || die "license not accepted"
fi

if [[ -e "$OUT" ]]; then
    die "$OUT already exists (remove it or pass --out to a new path)"
fi

# --- obtain the ISO ---------------------------------------------------------
if [[ -z "$ISO" ]]; then
    ISO="$ROOT/windowsphone81sdkupdate1.iso"
    DOWNLOADED_ISO=1
    echo "downloading the SDK ISO (~940 MiB) from Microsoft ..." >&2
    echo "  $ISO_URL" >&2
    if [[ "$DL" == curl ]]; then
        curl -fL -C - -o "$ISO" "$ISO_URL"
    else
        wget -c -O "$ISO" "$ISO_URL"
    fi
else
    [[ -e "$ISO" ]] || die "ISO not found: $ISO"
fi

echo "ISO SHA-256:" >&2
GOT_SHA="$(sha256sum "$ISO" | awk '{print $1}')"
echo "  $GOT_SHA" >&2
if [[ -n "$WANT_SHA" ]]; then
    [[ "$GOT_SHA" == "$WANT_SHA" ]] || die "ISO SHA-256 mismatch (got $GOT_SHA, want $WANT_SHA)"
    echo "  (matches --sha256)" >&2
elif [[ "$GOT_SHA" == "$ISO_SHA256_KNOWN" ]]; then
    echo "  (matches the known 2025-02-13 release)" >&2
else
    echo "  (note: differs from the known 2025-02-13 release $ISO_SHA256_KNOWN;" >&2
    echo "   Microsoft may have re-released the ISO — continuing)" >&2
fi

# --- extract: recursively open ISO + nested MSI/CAB, find the VHD by content -
WORK="$(mktemp -d "${TMPDIR:-/tmp}/wp81vhd.XXXXXX")"
cleanup() {
    rm -rf "$WORK"
    if [[ $DOWNLOADED_ISO -eq 1 && $KEEP_ISO -ne 1 ]]; then rm -f "$ISO"; fi
}
trap cleanup EXIT

# Does $1 look like a VHD? (dynamic VHD: footer cookie "conectix" at the start
# AND the trailing 512-byte footer; fixed VHD: only the trailing footer.)
is_vhd() {
    local f="$1" sz
    sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
    [[ "$sz" -gt 1024 ]] || return 1
    # trailing footer
    tail -c 512 "$f" 2>/dev/null | head -c 8 | grep -q '^conectix' && return 0
    # dynamic-VHD leading copy
    head -c 8 "$f" 2>/dev/null | grep -q '^conectix' && return 0
    return 1
}

# Search a directory tree for a VHD, first by name then by content.
find_vhd() {
    local dir="$1" f
    f=$(find "$dir" -type f -iname "$VHD_NAME" -printf '%s %p\n' 2>/dev/null \
        | sort -rn | awk 'NR==1{ $1=""; sub(/^ /,""); print }')
    if [[ -n "$f" ]] && is_vhd "$f"; then echo "$f"; return 0; fi
    while IFS= read -r -d '' cand; do
        if is_vhd "$cand"; then echo "$cand"; return 0; fi
    done < <(find "$dir" -type f -size +100M -print0 2>/dev/null)
    return 1
}

# Copy any license / EULA documents from the extracted tree next to the VHD,
# deduped by content, so the user can read the exact terms they accepted.
# The SDK ships its EULA inside the package rather than at a stable public URL,
# so this surfaces whatever license text the ISO actually carries.
surface_licenses() {
    local outdir="$1" n=0 seen="" sum ext dst
    while IFS= read -r -d '' lf; do
        sum=$(sha256sum "$lf" | awk '{print $1}')
        case " $seen " in *" $sum "*) continue ;; esac
        seen="$seen $sum"
        ext="${lf##*.}"
        if [[ $n -eq 0 ]]; then dst="$outdir/$VHD_NAME.license.$ext"
        else dst="$outdir/$VHD_NAME.license.$n.$ext"; fi
        cp -f "$lf" "$dst" && { echo "  license: $dst" >&2; n=$((n+1)); }
    done < <(find "$WORK" -type f \
                 \( -iname 'license*' -o -iname '*eula*' -o -iname '*_license_*' \) \
                 \( -iname '*.rtf' -o -iname '*.txt' -o -iname '*.htm' \
                    -o -iname '*.html' -o -iname '*.md' \) -print0 2>/dev/null)
    [[ $n -eq 0 ]] && echo "  (no license file found in the ISO; the SDK's EULA is also shown during install)" >&2
}

echo "extracting (this unpacks the ISO and any nested installers) ..." >&2
L0="$WORK/l0"; mkdir -p "$L0"
7z x -y -o"$L0" "$ISO" >/dev/null 2>&1 || die "could not open the ISO with 7z"

found=""
dirs=("$L0")
for level in 0 1 2 3; do
    for d in "${dirs[@]}"; do
        if found="$(find_vhd "$d")"; then break 2; fi
    done
    # descend: extract any container files found so far into fresh dirs
    next=()
    while IFS= read -r -d '' c; do
        od="$WORK/l$((level+1))_$(echo "$c" | md5sum | cut -c1-8)"
        mkdir -p "$od"
        7z x -y -o"$od" "$c" >/dev/null 2>&1 || true
        next+=("$od")
    done < <(for d in "${dirs[@]}"; do
                 find "$d" -type f \( -iname '*.msi' -o -iname '*.cab' \
                     -o -iname '*.wim' -o -iname '*.exe' -o -iname '*.msu' \) -print0
             done 2>/dev/null)
    [[ ${#next[@]} -eq 0 ]] && break
    dirs=("${next[@]}")
done

[[ -n "$found" ]] || die "could not find $VHD_NAME inside the ISO (layout may have changed; extract manually with 7z and look for a 'conectix' VHD)"

echo "found: $found" >&2
mkdir -p "$(dirname "$OUT")"
cp --reflink=auto "$found" "$OUT"
echo >&2
echo "wrote $OUT" >&2
echo "  size:   $(stat -c%s "$OUT") bytes" >&2
echo "  sha256: $(sha256sum "$OUT" | awk '{print $1}')" >&2
echo "loose license file from the ISO, if any (the EULA is normally shown by the installer):" >&2
surface_licenses "$(dirname "$OUT")"
echo "done. You can now run ./scripts/run-wp81.sh" >&2
