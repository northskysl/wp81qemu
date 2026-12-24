#!/usr/bin/env bash
# Run the Windows Phone 8.1 Update 1 emulator image under QEMU/KVM
# (patched QEMU build: hv-input touch, tulip-21140; phone-resolution VGA BIOS).
#
# usage: ./run-wp81.sh [options]
#   -d, --disk FILE   overlay disk to boot (default: test.qcow2; created on
#                     top of flash.update1.vhd if it does not exist)
#   -m, --mem MB      guest RAM (default: 1024)
#   --no-net          run without the network card (default: tulip-21140 NIC
#                     on QEMU user-mode networking, guest gets 10.0.2.15)
#   -p, --pcap        capture guest network traffic to work/net.pcap
#   -t, --trace       log VMBus / hv-input / NIC trace events to work/trace.log
#   -h, --help        show this help
#
# Monitor socket: work/mon.sock  (e.g. for screendump / quit)

set -euo pipefail

# Repo layout: run from the repo root. Expects:
#   qemu/build/qemu-system-x86_64   (built from qemu/wp81-emulator.patch)
#   firmware/vgabios-480x800.bin    (shipped)
#   flash.update1.vhd               (you supply; WP 8.1 Update 1 emulator image)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QEMU="$ROOT/qemu/build/qemu-system-x86_64"
BASE="$ROOT/flash.update1.vhd"
VGAROM="$ROOT/firmware/vgabios-480x800.bin"
WORK="$ROOT/work"

DISK="$ROOT/test.qcow2"
MEM=1024
NET=1
PCAP=0
TRACE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        -d|--disk)  DISK="$(realpath -m "$2")"; shift 2 ;;
        -m|--mem)   MEM="$2"; shift 2 ;;
        --no-net)   NET=0; shift ;;
        -p|--pcap)  PCAP=1; shift ;;
        -t|--trace) TRACE=1; shift ;;
        -h|--help)  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
done

for f in "$QEMU" "$BASE" "$VGAROM"; do
    [[ -e "$f" ]] || { echo "missing: $f" >&2; exit 1; }
done
mkdir -p "$WORK"

if pgrep -f -- "-name wp81-emulator" >/dev/null; then
    echo "a wp81-emulator VM is already running (it holds the disk lock)" >&2
    exit 1
fi

if [[ ! -e "$DISK" ]]; then
    echo "creating overlay $DISK on top of $(basename "$BASE")"
    qemu-img create -q -f qcow2 -b "$BASE" -F vpc "$DISK"
fi

# Never boot a master image directly: only qcow2 overlays with a backing file.
if [[ "$(realpath "$DISK")" == "$(realpath "$BASE")" ]] || [[ "$DISK" == *.vhd ]]; then
    echo "refusing to boot a master VHD directly: $DISK (use a qcow2 overlay)" >&2
    exit 1
fi
INFO="$(qemu-img info -U --output=json "$DISK")"
if ! grep -q '"format": "qcow2"' <<<"$INFO" || ! grep -q '"backing-filename"' <<<"$INFO"; then
    echo "refusing: $DISK is not a qcow2 overlay with a backing file" >&2
    exit 1
fi

ARGS=(
    -name wp81-emulator
    -enable-kvm -m "$MEM" -smp 2
    # Hyper-V enlightenments; hv_runtime is required for the guest to use VMBus
    -cpu host,hv_relaxed,hv_vapic,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_runtime,hv_reset,hv_frequencies
    # 480x800 portrait: VGA BIOS with every larger mode rewritten to 480x800
    -vga none -device "VGA,romfile=$VGAROM,edid=on,xres=480,yres=800"
    -drive "file=$DISK,if=ide"
    # VMBus + synthetic HID mouse = absolute touch input
    -device vmbus-bridge -device hv-input
    -monitor "unix:$WORK/mon.sock,server,nowait"
)

if [[ $NET -eq 1 ]]; then
    # Emulated DEC 21140 = Hyper-V "legacy network adapter" (dc21x4vm.sys);
    # our tulip-21140 carries the 0xdeaddeed marker at PCI config 0x7c.
    ARGS+=(-netdev user,id=n0 -device tulip-21140,netdev=n0)
    [[ $PCAP -eq 1 ]] && ARGS+=(-object "filter-dump,id=f0,netdev=n0,file=$WORK/net.pcap")
fi

if [[ $TRACE -eq 1 ]]; then
    ARGS+=(-trace 'vmbus_*' -trace 'hv_input_*' -D "$WORK/trace.log")
    [[ $NET -eq 1 ]] && ARGS+=(-trace 'tulip_*' -trace pci_cfg_write)
    echo "tracing to $WORK/trace.log"
fi

exec "$QEMU" "${ARGS[@]}"
