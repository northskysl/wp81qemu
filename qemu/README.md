# QEMU changes for the WP 8.1 emulator

`wp81-emulator.patch` contains everything needed, on top of a clean
**QEMU 10.0.16** tree (the version this was developed against; the changes are
small and should apply to nearby versions with minor offsets):

| File | Change |
|---|---|
| `hw/hyperv/hv-input.c` | **new device**: VMBus synthetic HID mouse (absolute touch) |
| `hw/hyperv/vmbus.c`, `include/hw/hyperv/vmbus.h`, `vmbus-proto.h` | `pipe_mode` support (named-pipe channel mode, required by hv-input) + channel type plumbing |
| `hw/hyperv/Kconfig`, `meson.build`, `trace-events` | build + trace points for hv-input |
| `hw/net/tulip.c`, `tulip.h`, `include/hw/pci/pci_ids.h` | **new `tulip-21140` NIC model** |
| `include/hw/pci/pci_ids.h` | PCI IDs for the 21140 |

## Why each piece exists

### `hv-input` — touch input
The WP 8.1 image has `vmbushid.sys`, a minidriver for the Hyper-V synthetic
HID mouse (class GUID `{CFA8B69E-5B4A-4cc0-B98b-8BA1A1F3F95A}`, the same one
Linux `drivers/hid/hid-hyperv.c` implements). There are **no USB host
controller drivers** in the image, so a `usb-tablet` cannot work. `hv-input`
is a VMBus device that speaks the same protocol:

```
guest: open channel → PROTOCOL_REQUEST (v2.0)
host : PROTOCOL_RESPONSE (approved) → INITIAL_DEVICE_INFO (HID + report desc)
guest: INITIAL_DEVICE_INFO_ACK
host : INPUT_REPORT messages (absolute X/Y, 0..0x7fff, + buttons/wheel)
```

Two gotchas that cost real time:

1. **The offer must be a named-pipe channel.** Without
   `VMBUS_CHANNEL_NAMED_PIPE_MODE` (0x10) and pipe type MESSAGE (4) in the
   offer's `user_data`, the guest hangs at the boot logo with a vCPU at 100%
   right after receiving the offer. The patch adds a `pipe_mode` class field
   that `send_offer()` writes into `user_data`.
2. Input comes from QEMU's input layer (`INPUT_EVENT_MASK_ABS|BTN`), so any
   absolute pointer device (or `vmctl.py`'s QMP `input-send-event`) drives it.

### `tulip-21140` — networking
`dc21x4vm.sys` (the driver for Hyper-V's "legacy network adapter", an emulated
DEC 21140A) refuses to start on hardware it doesn't think is Microsoft's: at
the top of MiniportInitialize it runs a Virtual PC `vpcext` instruction in
SEH, then reads **PCI config dword 0x7C and requires `0xDEADDEED`**. Stock
QEMU `tulip` (21143, `1011:0019`) fails both. The patch adds a `tulip-21140`
model: PCI `1011:0009`, subsystem `0A00:2114`, rev `0x20`, SROM subsystem IDs
patched, a 21140-format info leaf, and `pci_set_long(pci_conf + 0x7c,
0xdeaddeed)` in realize. The guest binds `dc21x4vm` and gets DHCP/DNS/TLS.

## Build

```bash
git clone https://gitlab.com/qemu-project/qemu.git
cd qemu
git checkout v10.0.16          # or the tag matching your tree
git apply /path/to/wp81-emulator.patch
mkdir build && cd build
../configure --target-list=x86_64-softmmu --enable-slirp
make -j$(nproc)
```

The resulting binary is `build/qemu-system-x86_64`.

## VGA BIOS (`firmware/vgabios-480x800.bin`)

QEMU's stock `vgabios-stdvga.bin` has no portrait VBE modes, so the WP boot
loader picks 1024×768 and the phone UI draws into part of a landscape
framebuffer. The shipped BIOS rewrites every VBE mode larger than 480×800 to
480×800 (mode table = 14-byte entries starting around `0x5acf`, width/height
at +3/+5), rebalancing the ROM checksum in the last byte. Bochs VGA accepts
any size, so only the mode list needed changing. Use it with:

```
-vga none -device VGA,romfile=firmware/vgabios-480x800.bin,edid=on,xres=480,yres=800
```

For 720×1280, regenerate the same way (all large modes → 720×1280) and set
`SoftGPU` Width/Height in the guest's SYSTEM hive to match.
