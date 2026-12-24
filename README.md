# Windows Phone 8.1 Update 1 on QEMU/KVM — no Hyper-V, no nested virtualization

*by Northsky*

Run the official **Windows Phone 8.1 Update 1** emulator image (from the WP 8.1
SDK) directly under QEMU/KVM on Linux, with accurate touch, phone-resolution
portrait display, working networking, and **two proven defeats of code
integrity** — a BCD-only smuggle that relaxes *user-mode* CI (enough for the OS
TLS stack) and a full *boot-chain binary unlock* that loads a modified kernel
(needed to complete modern TLS **in the browser**) — then use it as a test bed
for modernizing TLS and OS components on WP 8.1.

Everything here was done on a throwaway qcow2 overlay; the master VHDs are
never written to. No Hyper-V, no nested virtualization, no Windows host.

```
 ┌─────────────────────────────────────────────────────────────┐
 │  firmware (legacy BIOS) → bootmgr → mobilestartup.exe →     │
 │  winload.exe → ntoskrnl + ci.dll → user-mode DLLs           │
 └─────────────────────────────────────────────────────────────┘
    bootmgr: modifiable (not self-verified)     ← proven
    mobilestartup/winload: verified by bootmgr  ← proven (black screen / Auto Repair)
    ci.dll + ntoskrnl per-page CI               ← THE WALL

    Two proven routes past it:
      (A) BCD loadoptions " TESTSIGNING" (smuggled, CVE-2015-2552)
          → ci!CiInitialize relaxes USER-MODE CI → modified DLLs load
          → enough for the OS schannel TLS stack
      (B) binary-unlock the boot chain (compressed bootmgr → winload) and
          relax ntoskrnl's per-page CI → a modified KERNEL loads
          → a packaged app (IE) can map a patched page
          → modern TLS (GCM) completes in the browser
```

## Highlights

- **Boots to the Start screen** of the real WP 8.1 Update 1 emulator image on
  stock-ish QEMU + KVM (x86, legacy BIOS / Hyper-V Gen1 style boot).
- **Accurate touch**: a new QEMU VMBus device `hv-input` implementing the
  Hyper-V synthetic HID mouse protocol (the same one Linux `hid-hyperv.c`
  speaks); taps land 1:1 on the 480×800 phone UI.
- **480×800 portrait display** from boot through the Start screen, via a
  patched VGA BIOS whose VBE mode list is rewritten to phone sizes.
- **Working networking**: `dc21x4vm.sys` (Hyper-V "legacy network adapter")
  only binds hardware presenting PCI config dword `0x7C == 0xDEADDEED`; a new
  `tulip-21140` QEMU device does. Guest gets DHCP, DNS, and makes TLS 1.2
  connections; automatic root-certificate update (ctldl.windowsupdate.com)
  works, so Let's Encrypt / DigiCert G2 chains validate.
- **Code integrity defeated two ways, both proven.**
  - *User-mode CI, BCD edit only* (no bootmgr/winload/ci.dll binary patching):
    smuggle `TESTSIGNING` past winload's option scrubber using the CVE-2015-2552
    UTF-16→ANSI low-byte truncation flaw. A modified (effectively unsigned)
    system DLL loads and the system stays stable — enough for the OS schannel
    TLS stack.
  - *Modified kernel images, full boot-chain binary unlock*: decompress and
    repatch the compressed `bootmgr`, unlock `winload`, and relax `ntoskrnl`'s
    per-page CI so a packaged app (IE Mobile) can map a patched page. This is the
    route the **in-browser** GCM result runs on (§7); the OS-client-only build
    needs only the BCD smuggle.
- **Modern TLS added to the phone's own stack: ECDHE-RSA-AES-GCM.** Stock WP 8.1
  has no `TLS_ECDHE_RSA_WITH_AES_128/256_GCM` (0xC02F/0xC030) — the suite most
  RSA-certificate sites prefer. Patched `NCRYPTSSLP.DLL` + `SCHANNEL.DLL` +
  registry now **offer, negotiate, and complete** both suites — proven end to
  end, **in IE Mobile, against the live internet**: it fetches the real
  `iecvlist.microsoft.com` compat list over 0xC030 with Microsoft's genuine
  certificate (via the kernel-CI route and modern roots above). See §7.
- **Deep reverse-engineering notes** of the WP 8.1 boot chain, winload's
  option scrubber, ntoskrnl's CI-flag parser, and ci.dll's `CiInitialize`
  (see `docs/`).

## Repository layout

```
README.md                  this file
docs/
  ENGINEERING-LOG.md       technical record: boot chain, CI bypass RE, touch/
                           display/networking, TLS plan, offline-edit workflows
tools/
  bcd_smuggle.py           add/remove a smuggled BCD loadoptions element (CVE-2015-2552)
  dump_bcd.py              dump BCD hive structure
  fat_read.py / fat_write.py        read/write files in the FAT EFIESP partition image
  fat_replace.py           replace a FAT root file (e.g. \BOOTMGR), growing/shrinking its chain
  xca_huff_decompress.py / xca_huff_compress.py  unpack/repack the LZXPRESS-Huffman bootmgr payload
  hive_replay.py           replay Win8.1 .LOG1/.LOG2 hive logs (dirty-hive fix)
  ntfs_inplace.py          replace a file inside an NTFS partition image in place
  ntfs_set_initsize.py     raise a file's initialized size in NTFS (for hive growth)
  push_partition.py        write changed 4 KiB ranges of a partition image into a qcow2
  peimports.py             PE import table → IAT addresses
  regread.py               read values from offline Windows registry hives
  sslp_table.py            dump NCRYPTSSLP.DLL's cipher-suite table
  patch_ncryptsslp.py      add 0xC02F/0xC030 to NCRYPTSSLP.DLL (repurpose CBC records)
  patch_schannel.py        teach SCHANNEL.DLL to accept/drive 0xC02F/0xC030 (code cave)
  patch_sysreg.py          register 0xC02F/0xC030 in the SYSTEM hive so schannel offers them
  patch_bootchain.py       unlock a boot stage (bootmgr/winload) so a modified next stage loads
  bmxh_repack.py           splice a patched bootmgr PE back into the \BOOTMGR BMXH container
  patch_kernel_ci.py       relax ntoskrnl per-page CI so a packaged app (IE) maps a patched page
  install_root.py          add trusted roots (e.g. DigiCert G2/G3) to a SOFTWARE hive ROOT store
  vmctl.py                 QMP control: screendump, input events, for headless UI tests
  vmtype.py                QMP: send keystrokes to the guest (qcode keys)
  connect_hook.c           LD_PRELOAD shim: redirect guest :443 to a local test server
  fetch_image.sh           fetch Microsoft's SDK ISO and extract flash.update1.vhd (Linux, no Windows)
qemu/
  wp81-emulator.patch      QEMU changes: hv-input device + tulip-21140 NIC
  README.md                how to build
firmware/
  vgabios-480x800.bin      VGA BIOS with VBE modes rewritten to 480×800
scripts/
  run-wp81.sh              launch script (overlay safety checks, touch, NIC, tracing)
```

**Not included:** the Microsoft emulator VHDs and any Microsoft binaries. You
must supply your own copy of `flash.update1.vhd` from the *Windows Phone 8.1
SDK* emulator images (`...\Microsoft SDKs\Windows Phone\v8.1\Emulation\Images\`).
On Linux, `tools/fetch_image.sh` can download the SDK ISO from Microsoft's
official server and extract the VHD for you (it redistributes nothing; you must
accept Microsoft's license — presented by the SDK installer, not shipped as a
loose file in this ISO). The ISO is ~940 MiB (SHA-256
`ce5cba83133aa71c58353fd9e34ae143555adf78cb200f7ec77217a77b5d244d`, Microsoft's
2025-02-13 release) and the extracted VHD is ~1.65 GiB. See [Legal](#legal).

## Requirements

- Linux x86_64 with KVM
- An upstream QEMU tree **built with the patch in `qemu/`** (developed against
  QEMU 10.0.16; the patch should apply to nearby versions — see
  `qemu/README.md`); plus `qemu-img`, `qemu-io`
- Python 3 with `python3-hivex` (Debian/Ubuntu: `python3-hivex libhivex0`)
- The WP 8.1 Update 1 emulator image `flash.update1.vhd` (VHD format, ~1.65 GiB)
- Optional: `ntfs-3g` tools (`ntfscat`, `ntfsls`) for inspecting the OS partition

## Quick start

```bash
# 1. put flash.update1.vhd in the repo root (or edit scripts/run-wp81.sh)
#    on Linux, to pull it straight from Microsoft's SDK ISO:
#    ./tools/fetch_image.sh --accept-license

# 2. build QEMU with the patch (see qemu/README.md), then:
cd qemu && git apply ../wp81-emulator.patch
# ... build as usual (x86_64-softmmu target is enough) ...

# 3. create the overlay and boot (the script refuses to boot a master VHD)
./scripts/run-wp81.sh
```

The script creates `test.qcow2` on top of `flash.update1.vhd` if missing, and
boots with touch (`hv-input`), the 480×800 VGA BIOS, and the tulip-21140 NIC
on user-mode networking (guest gets 10.0.2.15). Monitor socket: `work/mon.sock`.

### Defeating code integrity (the BCD smuggle)

```bash
# extract the EFIESP partition (MBR partition 1, LBA 1, 32 MiB FAT16)
qemu-img dd -f qcow2 -O raw if=test.qcow2 of=efiesp.img bs=512 skip=1 count=65536

# add the smuggled TESTSIGNING loadoptions element to the BCD hive
python3 tools/fat_read.py efiesp.img boot/bcd bcd
python3 tools/bcd_smuggle.py add bcd TESTSIGNING --pos 2 -o bcd.new
python3 tools/fat_write.py efiesp.img boot/bcd bcd.new

# push the modified EFIESP back into the overlay (start sector 1)
python3 tools/push_partition.py efiesp.orig.img efiesp.img test.qcow2 1
```

Reboot. The kernel now receives ` TESTSIGNING` on its command line and
`ci.dll` relaxes user-mode code integrity — modified system DLLs load.

> **Why `TESTSIGNING` and not the others?** In this build,
> `DISABLE_INTEGRITY_CHECKS` computes a zero CI flag word which
> `ci!CiInitialize` rejects as `STATUS_INVALID_PARAMETER`, and
> `NOINTEGRITYCHECKS` is not parsed by this kernel at all. Details in
> `docs/ENGINEERING-LOG.md` §3 ("The solution: BCD-only TESTSIGNING smuggle").

### Adding the ECDHE-RSA-GCM suites (the TLS work, end to end)

For the **OS schannel client** the fix is three parts — two patched DLLs **and**
a registry edit (the in-browser result adds two more steps, below). All three
targets live inside the MainOS partition, so extract it once, edit the three
files in place, and push the partition back in one shot. Every patch is
size-stable (the DLL patches are surgical / code-cave; the hive edit is a
same-length rename), so `ntfs_inplace.py` can overwrite each file without
resizing, and no `ntfs_set_initsize.py` step is needed.

```bash
# extract MainOS (MBR partition 5, start sector 88193)
qemu-img dd -f qcow2 -O raw if=test.qcow2 of=mainos.img bs=512 skip=88193 count=5022840
cp mainos.img mainos.orig.img            # keep an unmodified copy for the diff-push

# 1. carve out the three originals so we can patch copies of them
ntfscat mainos.img /Windows/system32/NCRYPTSSLP.DLL        > NCRYPTSSLP.orig.DLL
ntfscat mainos.img /Windows/system32/SCHANNEL.DLL          > SCHANNEL.orig.DLL
ntfscat mainos.img /Windows/system32/config/SYSTEM         > SYSTEM.orig

# 2. produce the three patched files (each recomputes its own PE checksum / hive seq)
python3 tools/patch_ncryptsslp.py NCRYPTSSLP.orig.DLL NCRYPTSSLP.DLL   # repurpose CBC records
python3 tools/patch_schannel.py   SCHANNEL.orig.DLL   SCHANNEL.DLL     # retarget suite-ID gates
python3 tools/patch_sysreg.py     SYSTEM.orig         SYSTEM           # register names so it OFFERS

# 3. write all three back into MainOS in place
python3 tools/ntfs_inplace.py mainos.img /Windows/system32/NCRYPTSSLP.DLL    NCRYPTSSLP.DLL
python3 tools/ntfs_inplace.py mainos.img /Windows/system32/SCHANNEL.DLL      SCHANNEL.DLL
python3 tools/ntfs_inplace.py mainos.img /Windows/system32/config/SYSTEM     SYSTEM

# 4. push only the changed ranges back into the overlay
python3 tools/push_partition.py mainos.orig.img mainos.img test.qcow2 88193
```

Sanity-check the registry edit before (or after) pushing with
`python3 tools/patch_sysreg.py --check SYSTEM`, which reports the current
ECDHE-RSA GCM/CBC state of the hive.

To patch just one DLL (e.g. a quick NCRYPTSSLP-only experiment), run only that
file's steps 1–3 and the same step 4.

> ⚠️ **Every byte is live.** An early "harmless" test patch corrupted one
> character of a cipher-suite *name* string in NCRYPTSSLP.DLL; CI happily
> loaded the image under TESTSIGNING, but the corrupted name broke TLS at
> runtime and caused spontaneous reboots. Fix strings carefully and recompute
> PE checksums.

### Completing the handshake in the browser (kernel CI fix + boot-chain unlock)

The steps above satisfy the **OS schannel client**. IE Mobile is a packaged
process whose patched image page is validated by a kernel path the BCD smuggle
doesn't cover, so an in-browser result also needs `ntoskrnl.exe`'s per-page CI
relaxed — which in turn means loading a modified kernel, i.e. the boot-chain
binary unlock (engineering log §3). Patch the kernel, then unlock each boot
stage that validates the next. Applied **on top of** the GCM steps above.

Both kernel binaries live in `\Windows\System32` on MainOS. `ntoskrnl.exe` reads
out with `ntfscat`; `winload.exe` does not on this image — reach the boot files
through the tools' MFT-scan path handling, not plain ntfs-3g (engineering log §3).

```bash
# --- kernel: relax per-page CI; winload: so the modified kernel loads (MainOS, p5) ---
ntfscat mainos.img /Windows/system32/ntoskrnl.exe > ntoskrnl.orig   # winload.orig: see §3
python3 tools/patch_kernel_ci.py ntoskrnl.orig ntoskrnl.exe
python3 tools/patch_bootchain.py winload.orig  winload.exe            # --stage auto (winload @0x360fd)
python3 tools/ntfs_inplace.py mainos.img /Windows/system32/ntoskrnl.exe  ntoskrnl.exe
python3 tools/ntfs_inplace.py mainos.img /Windows/system32/winload.exe   winload.exe
python3 tools/push_partition.py mainos.orig.img mainos.img test.qcow2 88193

# --- bootmgr: so the modified winload loads (EFIESP, partition 1, a FAT-root file) ---
qemu-img dd -f qcow2 -O raw if=test.qcow2 of=efiesp.img bs=512 skip=1 count=65536
cp efiesp.img efiesp.orig.img
python3 tools/fat_read.py efiesp.img BOOTMGR BOOTMGR
python3 tools/xca_huff_decompress.py BOOTMGR 0x88b0 bootmgr.pe        # declen = BMXH @0x68a8
python3 tools/patch_bootchain.py bootmgr.pe bootmgr.pe.patched --stage bootmgr
python3 tools/bmxh_repack.py BOOTMGR bootmgr.pe.patched BOOTMGR.new   # truncates, checksums, recompresses
python3 tools/fat_replace.py efiesp.img BOOTMGR BOOTMGR.new
python3 tools/push_partition.py efiesp.orig.img efiesp.img test.qcow2 1
```

### Trusting modern roots (so real Microsoft sites validate)

The 2014 image's root store predates today's public roots. Install the ones the
live endpoints chain to — DigiCert Global Root G2 (RSA; `iecvlist`) and G3 (ECC;
`discoveryservice`):

```bash
ntfscat mainos.img /Windows/system32/config/SOFTWARE > SOFTWARE.orig
python3 tools/install_root.py SOFTWARE.orig SOFTWARE digicert_g2.der digicert_g3.der
# if install_root reports the hive grew past the NTFS initialized size, raise it first:
#   python3 tools/ntfs_set_initsize.py mainos.img 17372 <new-size> 0x40000
python3 tools/ntfs_inplace.py mainos.img /Windows/system32/config/SOFTWARE SOFTWARE
python3 tools/push_partition.py mainos.orig.img mainos.img test.qcow2 88193
```

With these in place IE Mobile fetches the live `iecvlist.microsoft.com` compat
list over 0xC030. (`discoveryservice.windowsphone.com` still fails — its own
certificate expired in 2024, a Microsoft-side expiry.)

## The CI bypass, in one paragraph

WP 8.1's `winload.exe` reads the `loadoptions` string from BCD element
`0x12000030`, scrubs forbidden tokens (`DISABLE_INTEGRITY_CHECKS`,
`NOINTEGRITYCHECKS`, `DISABLEELAMDRIVERS`, and — conditionally —
`TESTSIGNING`/`DEBUG`) with a case-sensitive **UTF-16** substring search, then
converts the string to ANSI for the kernel by **truncating each code point to
its low byte** (CVE-2015-2552). Encoding the token's characters as code points
that share the token's low bytes (e.g. `S`→U+0153) makes the token invisible
to the scrubber while the kernel still receives it. ntoskrnl's option matcher
requires word boundaries (start/space before, NUL/space after — `/` does *not*
count), so the payload is `" TEŒTSIGNING"` → kernel sees ` TESTSIGNING`. This
sets bit 3 of the CI flag word passed to `ci!CiInitialize`, which relaxes
user-mode image validation. **No bootmgr, winload, or ci.dll binary is
modified** for this route, so the compressed-bootmgr wall is irrelevant here.
(That wall — defeating kernel-image validation by binary-patching the boot
chain — was solved separately; see the engineering log, §3 "Breaking the wall".)

This smuggle relaxes **user-mode** image validation, which is all the OS
schannel client needs. A **packaged / app-container** process such as IE Mobile
takes a different, kernel-side path to validate a patched image page (an
on-demand prototype-PTE fault), so getting the GCM patch to work *in the
browser* additionally needs a small `ntoskrnl.exe` CI fix
(`tools/patch_kernel_ci.py`) — and that modified kernel loads only via the
boot-chain binary unlock above. See §7 of the engineering log.

## Status of the TLS modernization (secondary goal)

The emulator is a test bed for getting WP 8.1 (and real Lumias) onto today's
HTTPS internet. Verified working:

- TLS 1.2 with ECDSA certs chains to built-in or auto-updated roots
  (letsencrypt.org, api.live.net / DigiCert G2 — the phone's background
  CryptoAPI client fetches missing roots from Microsoft's live root program).
- Automatic root update via `ctldl.windowsupdate.com` works **for that
  background client**. It did not carry the in-browser IE result: the live
  `iecvlist` fetch validated against the compiled-in 2014 store, so the modern
  roots were installed explicitly with `install_root.py` (below) rather than
  left to auto-update. Treat the 2014 root store as the thing to fix for IE.
- **`TLS_ECDHE_RSA_WITH_AES_128/256_GCM` (0xC02F/0xC030) — added and proven end
  to end, in the browser, against the live internet.** Stock WP 8.1 has AES-GCM
  only for ECDHE-ECDSA / DHE-RSA / RSA, never for ECDHE-RSA, so RSA-certificate
  sites that only offer ECDHE-RSA-GCM failed. The patched stack now **offers,
  negotiates, and completes** both suites, and **IE Mobile fetches the real
  `iecvlist.microsoft.com` compat list over 0xC030** with Microsoft's genuine
  certificate.

The fix has four parts:

1. Repurpose the unused ECDHE-RSA-CBC records in `NCRYPTSSLP.DLL`
   (`tools/patch_ncryptsslp.py`).
2. Retarget two suite-ID gates in `SCHANNEL.DLL` into a code cave
   (`tools/patch_schannel.py`).
3. The part that actually makes the phone *offer* the suites — add each suite
   name to **four** registry locations (`tools/patch_sysreg.py`), including a
   per-suite provider subkey that the offer builder resolves via
   `BCryptQueryProviderRegistration`.

Those three make the **OS schannel client** offer, negotiate, and complete
0xC030 (host pcap: ClientHello offers c030/c02f → server selects **0xC030** →
full ClientKeyExchange / ChangeCipherSpec / Finished). For the result **in the
browser** two more pieces are needed, because IE is a packaged process with a
stricter per-process code-integrity path:

4. A kernel per-page CI fix so IExplore can map the patched GCM page
   (`tools/patch_kernel_ci.py`; needs the §3 boot-chain unlock to load the
   modified kernel), and — for the live internet — install the modern roots
   (`tools/install_root.py`: DigiCert Global Root G2/G3), which the 2014 image's
   compiled-in store lacks.

The earlier belief that IE's failure was certificate validation was wrong: IE
was fail-faulting on the patched page's CI hash before it ever evaluated the
cert. Details and the reverse-engineering path are in `docs/ENGINEERING-LOG.md`
§7.

## Tools reference

| Tool | Purpose |
|---|---|
| `bcd_smuggle.py` | Add/remove a smuggled `loadoptions` element in a BCD hive. `show`, `add <TOKEN> [--pos N] [--mode single\|all]`, `remove`. Writes a new hive file. |
| `dump_bcd.py` | Dump the whole BCD hive (keys, value types, UTF-16 previews). |
| `fat_read.py` / `fat_write.py` | Read/write a file inside a FAT16/FAT32 partition image (LFN-aware). |
| `fat_replace.py` | Replace a file's contents in a FAT16 image, including FAT **root** files like `\BOOTMGR` that `fat_write.py` silently skips (grows/shrinks the cluster chain). |
| `xca_huff_decompress.py` / `xca_huff_compress.py` | Unpack / repack the LZXPRESS-Huffman ([MS-XCA]) `bootmgr.exe` payload, for the boot-chain binary unlock (§3). The compressor is match-capable so the repacked payload stays within the boot stub's load buffer (which has headroom past the original compressed size; a literals-only stream would overflow it). |
| `hive_replay.py` | Replay Win8.1 hive logs to make a dirty hive clean. |
| `ntfs_inplace.py` | Overwrite a file inside an NTFS partition image in place. |
| `ntfs_set_initsize.py` | Raise a file's initialized NTFS size (needed when a hive grows). |
| `push_partition.py` | Diff two partition images and write only the changed 4 KiB ranges into a qcow2 overlay. |
| `peimports.py` | Map a PE's import table to IAT addresses. |
| `regread.py` | Read values from offline registry hives. |
| `sslp_table.py` | Dump NCRYPTSSLP.DLL's 0x58-byte cipher-suite records. |
| `patch_ncryptsslp.py` | Add 0xC02F/0xC030 by repurposing the unused ECDHE-RSA-CBC records in `NCRYPTSSLP.DLL` (in place; fixes the PE checksum). |
| `patch_schannel.py` | Retarget the two hardcoded suite-ID gates in `SCHANNEL.DLL` into a `.text` code cave so 0xC02F/0xC030 are accepted and correctly driven. |
| `patch_sysreg.py` | Register the GCM suites in an offline `SYSTEM` hive so schannel *offers* them: size-stable rename of the six unused ECDHE-RSA-CBC-SHA2 names to their GCM equivalents across the `Functions` lists and per-suite subkeys, with `lh` hash/sort and base-block checksum repair. |
| `patch_bootchain.py` | Unlock a boot stage so a modified next stage loads: force `ImgpFilterValidationFailure`→`STATUS_SUCCESS` (`xor eax,eax; ret 4`) at the stage entry and recompute the PE checksum. Auto-detects `winload.exe` (@0x360fd) vs the decompressed `bootmgr.exe` (@0x19d5a); `--stage`, `--check`. |
| `bmxh_repack.py` | Splice a patched decompressed `bootmgr.exe` back into the `\BOOTMGR` BMXH container: truncate to the original decompressed length, recompute the PE checksum, recompress (via `xca_huff_compress.py`), and rewrite the BMXH compressed length. |
| `patch_kernel_ci.py` | Relax `ntoskrnl.exe`'s per-page CI so a packaged app (IE) can map a patched user-mode image page: branch-redirect both `STATUS_INVALID_IMAGE_HASH` gates (the load-time `MiValidateImagePages` and the on-demand prototype-PTE resolver) to their page-insert success block, then recompute the PE checksum. Needs the §3 boot-chain unlock to load. `--check` to preview. |
| `install_root.py` | Add trusted root certificates (DER/PEM) to the ROOT store of an offline `SOFTWARE` hive so modern chains validate (e.g. DigiCert Global Root G2/G3); optionally clears revocation checking. May grow the hive → raise initialized size with `ntfs_set_initsize.py` first. |
| `vmctl.py` | QMP helper: `shot FILE.ppm`, tap/click events, for headless UI tests. |
| `vmtype.py` | QMP helper: type text into the guest (`input-send-event` qcode keys). |
| `connect_hook.c` | `LD_PRELOAD` shim that reroutes the guest's outbound `:443` to a local `openssl s_server`, for exercising the TLS stack end to end without a public peer. |
| `fetch_image.sh` | Download the WP 8.1 SDK Update 1 ISO from Microsoft's official server and extract `flash.update1.vhd` from it (recursive 7z; finds the VHD by its `conectix` footer, not a hardcoded path). Linux-only, no Windows, no root. License-gated (the EULA is shown by the SDK installer; the script saves a loose license file next to the VHD only if the ISO carries one); redistributes nothing. `--iso` to use an ISO you already have. |

## Acknowledgements

- **CVE-2015-2552** (Myriachan) — the winload loadoptions truncation flaw this
  repo's smuggle is based on. Fixed in MS15-111 / KB3088195, i.e. *after* this
  2014 image, so it is unpatched here.
- **EfiGuard** (Mattiwatti) — reference for the `ImgpValidateImageHash`
  patching method (not needed for the BCD route, kept for the kernel-patch
  route).
- **WPInternals** — the WP community unlock tooling that motivated this work.
- The Linux `hid-hyperv.c` synthetic-mouse protocol, which `hv-input` mirrors.

## Legal

This repository contains **only original code, scripts, and documentation**.
It contains **no Microsoft binaries and no emulator images**. The Windows
Phone 8.1 SDK and its emulator images are Microsoft property; you must obtain
them yourself and comply with Microsoft's license terms. `tools/fetch_image.sh`
is a convenience that downloads the SDK ISO from Microsoft's own official server
to *your* machine and extracts the VHD locally for your own interoperability /
preservation use; it hosts, bundles, and redistributes nothing, and it requires
you to accept Microsoft's license. The VGA BIOS in
`firmware/` is a modified copy of QEMU's `vgabios-stdvga.bin` (see
`qemu/README.md`); the QEMU patch is derived from QEMU (GPLv2). This project
is intended for interoperability, security research, and preservation of
legacy platform software. Use it on devices and images you own, and respect
the code-integrity and licensing terms of the software you modify.
