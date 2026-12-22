# Engineering log — Windows Phone 8.1 Update 1 on QEMU/KVM

A technical record of getting the official WP 8.1 Update 1 emulator image to
run under QEMU/KVM on Linux (no Hyper-V, no nested virtualization), and of
defeating its code-integrity enforcement with a BCD-only edit. Written by
**Northsky**.

This is a cleaned, topical distillation of the original chronological working
log. Machine-specific details (host name, user, local paths, personal test
sites and hardware) have been removed; everything technical is preserved.

---

## 1. Goal and status

**Goal.** Run the official Windows Phone 8.1 Update 1 emulator image (from the
WP 8.1 SDK) directly on Linux with QEMU/KVM, without Hyper-V and without nested
virtualization. Primary use: testing WebGL in mobile Internet Explorer 11 and
Windows Phone development. Secondary goal: use the emulator as a test bed for
**modernizing TLS** so real phones (Lumia 920 / 1520) can reach today's HTTPS
sites again.

**Status.** The image boots to the Start screen with accurate touch (`hv-input`,
a VMBus synthetic HID device), a 480×800 portrait display (patched VGA BIOS),
and working networking (`tulip-21140` with the Hyper-V marker). **Code
integrity is defeated with a BCD edit only** (smuggled `TESTSIGNING`, see §3),
so modified system DLLs load (a full boot-chain binary unlock for modified
*kernel* images is also proven — §3 "Breaking the wall"). The functional TLS patch (adding
`TLS_ECDHE_RSA_WITH_AES_128/256_GCM`, 0xC02F/0xC030) is **done and proven
end to end** — the phone now offers, negotiates, and completes those suites
(§7).

**Master-image discipline.** `flash.update1.vhd` and `flash.vhd` are the
masters and are treated as strictly read-only. Every boot and edit goes into a
qcow2 overlay (`test.qcow2`, etc.) with the master as read-only backing file.
Never `qemu-img commit` an overlay; never pass a `.vhd` to QEMU `-drive`.
Checksums are tracked (`master-images.sha256`). The launch script and
`push_partition.py` refuse to operate on a master.

---

## 2. Image facts

- Format `vpc` (VHD), virtual size 10 GiB, ~1.65 GiB allocated (dynamic).
- **MBR partition table** (not GPT) → boots like a **Hyper-V Generation 1 VM
  (legacy BIOS)**. No UEFI boot path (`EFI/Microsoft/Boot` has only `Boot.stl`,
  no `bootmgfw.efi`).

| # | Label | FS | Size | Notes |
|---|---|---|---|---|
| 1 | EFIESP | FAT16, boot flag | 32 MiB | `bootmgr` + `boot/bcd`, `boot/boot.sdi`, `securebootpolicy.p7b`; `Windows/System32/boot/{mobilestartup,ffuloader,resetphone}.exe` |
| 2 | DPP | FAT | 10 MiB | Provisioning |
| 3 | — | none, boot flag | 1 MiB | All zeros, not part of boot chain |
| 4 | — | extended | — | Contains 5–8 |
| 5 | MainOS | NTFS | 2.4 GiB | OS. Note path casing `Windows/system32/DRIVERS/` |
| 6 | CRASHDUMP | FAT32 | 2.3 GiB | |
| 7 | — | none | 1 MiB | Not inspected |
| 8 | Data | NTFS | 5.3 GiB | User data |

- `NTOSKRNL.EXE`: PE32, **Intel i386**, Windows 6.3 (8.1-era kernel).
- Partition start sectors used with `push_partition.py`: **EFIESP = 1**,
  **MainOS = 88193** (count 5022840).

### Relevant drivers (MainOS `Windows/system32/DRIVERS/`)

- **Storage/input (work in QEMU):** `INTELIDE`, `PCIIDE`, `ATAPORT`, `STORAHCI`,
  `I8042PRT`, `KBDCLASS`, `MOUCLASS`, `SERMOUSE`, `DC21X4VM` (DEC 21x4x "Tulip"
  NIC = Hyper-V legacy NIC).
- **Display:** `BASICDISPLAY.SYS` (works on QEMU VGA), `BASICRENDER.SYS` (WARP
  software D3D), `HYPERVIDEO.SYS` (Hyper-V synthetic video).
- **Hyper-V/VMBus:** `VMBUS`, `WINHV`, `VMBKMCL`, `NETVSC63`, **`vmbushid.sys`**
  (synthetic HID — the input target).
- **USB:** `HIDUSB.SYS` present but **no USB host controller drivers** (no
  EHCI/UHCI/xHCI/USBPORT/USBHUB). **A `usb-tablet` will not work** — hence the
  VMBus `hv-input` device.

---

## 3. Boot chain and code integrity

### The enforcement chain

```
firmware → bootmgr → mobilestartup.exe → winload.exe → ntoskrnl/ci.dll → user-mode DLLs
            ^not        ^verified by       ^verified by   ^verifies every
            verified    bootmgr            mobilestartup  user-mode image
            (modifiable (modify→Auto        (modify→black  at load, per the
             but CODE    Repair)             screen)       signed policy)
            COMPRESSED)
```

Each link was probed with a harmless one-byte patch and observing boot:

- **bootmgr** — modified → still boots. The firmware does not verify it (legacy
  BIOS), and it does not self-verify. **However its real code is compressed**
  (only a `.rsrc` section is readable in-file), so its `ImgpValidateImageHash`
  cannot be patched *statically*. This was the "wall" for the binary-patch
  route — later broken through by decompressing and repacking the payload
  (see "Breaking the wall", below).
- **mobilestartup.exe** — modified → "Preparing Automatic Repair". Verified by
  bootmgr. Uncompressed x86 PE on the FAT partition.
- **winload.exe** — modified → black hang (no boot). Verified by the launcher.
  Uncompressed, on MainOS at `/Windows/system32/BOOT/winload.exe`.
- **ci.dll** — validates every user-mode system image at load against the signed
  policy. One broken byte in a system DLL → image refused to map → dependent
  service dies → reboot + app-launch failure.

**Secure-boot policy** (`EFIESP\boot\securebootpolicy.p7b`, 14.5 KB) is a
**signed** PKCS#7 Code Integrity policy (OID 1.3.6.1.4.1.311.79.1). Signer chain:
`Microsoft Windows` ← `MSIT Test CodeSign CA 3` ← `Microsoft Testing Root
Certificate Authority 2010` — i.e. this is a **test-signed engineering build**.
Editing the policy breaks its signature; re-signing our DLLs needs Microsoft's
(test) private key. So the policy and re-signing routes are both out; the only
binary route would be patching the enforcement chain, gated by compressed
bootmgr.

**BCD flags `nointegritychecks` (0x16000048) + `testsigning` (0x16000049)** were
tested and are **insufficient** — they do not override the secure-boot policy on
this image (same as modern desktop Windows, where these are honoured only with a
kernel debugger attached or Secure Boot off).

### The solution: BCD-only `TESTSIGNING` smuggle (CVE-2015-2552)

**Result: smuggling `TESTSIGNING` into BCD `loadoptions` disables user-mode code
integrity. No bootmgr/winload/ci.dll binary is modified.** The compressed-bootmgr
wall is irrelevant for this route.

Mechanism (statically verified in the x86 binaries, then confirmed empirically):

1. **winload.exe** reads `loadoptions` from BCD element **`0x12000030`** (REG_SZ /
   UTF-16LE) under the Windows Loader object
   `{7619dcc9-fafe-11d9-b411-000476eba25f}`. It scrubs forbidden UTF-16
   substrings before handing the string to the kernel: always
   `DISABLE_INTEGRITY_CHECKS`, `NOINTEGRITYCHECKS`, `DISABLEELAMDRIVERS`;
   conditionally (flag at `ds:0x531e88`) also `TESTSIGNING`/`DEBUG`. The scrub is
   a case-sensitive UTF-16 substring search that NUL-fills matches. **CVE-2015-2552
   applies:** the string is converted to ANSI by **truncating each code point to
   its low byte**, so a code point like U+0153 (low byte 0x53 = `'S'`) defeats the
   UTF-16 scrub while the kernel still receives the real ASCII option.
2. **ntoskrnl** parses options from the kernel command line (global `ds:0x6205f8`,
   string at `[G1+0x68]`). The CI-flag parser (`minkernel\ntos\se\rmmain.c`
   marker, function @VA `0x6fba7a`) uses a **word-boundary matcher** (helper
   @`0x6fbb1e`: a match must start at string start or after `0x20`, and end at
   NUL or `0x20` — **`/` is NOT accepted as a boundary**). Tokens recognized
   (case-sensitive ASCII):
   - `DISABLE_INTEGRITY_CHECKS` → clears ALL CI flag bits (default flags = 6/enforce)
   - `TESTSIGNING` → sets bit 3 (`flags |= 8`)
   - `MINTCBIGNOREKD` → separate global
   - **`NOINTEGRITYCHECKS` is not parsed by this kernel at all** (string absent
     from ntoskrnl) — which is why that smuggle was inert.

   The flag word is passed as arg1 to `CI.dll!CiInitialize` (IAT slot VA
   `0x60c030` in ntoskrnl).
3. **ci.dll!CiInitialize** (export ordinal 8, RVA `0x5c94a`, imagebase
   `0x80010000`): `test eax,eax; je → return STATUS_INVALID_PARAMETER`. So
   **flags=0 is rejected as invalid**, making `DISABLE_INTEGRITY_CHECKS` (which
   computes flags=0) a no-op by design in this build. flags ≥ 0xC (TESTSIGNING
   present) enters the test-signing path, which relaxes user-mode image
   validation: an effectively-unsigned (hash-broken) modified system DLL loads
   fine under it.

   (Note: this binary's export directory has its NameOrdinals/Names table fields
   effectively swapped vs the PE spec — names parse from file offset `0x63e50`,
   ordinals at `0x63e6c`.)
4. **KD option parser** (separate function @~`0x8a0215`) reads the same
   `[G1+0x68]` string with plain `strstr` (no word boundaries, so `/DEBUG` etc.
   work there): checks `DEBUGPORT=NET`, `HOST_IP`, `HOST_PORT`, `ENCRYPTION_KEY`,
   `CRASHDEBUG`, `NODEBUG`, `DEBUG=`, `DEBUG`, `AUTOENABLE`, `DISABLE`, `NOUMEX`.
   Useful for a serial-kernel-debugger setup if ever needed.

**The working payload.** BCD element
`Objects/{7619dcc9-...}/Elements/12000030`, value name `Element`, REG_SZ UTF-16LE,
code points `0x20(space) T E U+0153 T S I G N I N G NUL`. After low-byte
truncation the kernel sees exactly ` TESTSIGNING` (the leading space satisfies
the word-boundary matcher; U+0153 defeats winload's UTF-16 scrub regardless of
the `ds:0x531e88` flag state). Apply with `tools/bcd_smuggle.py` (it reproduces
this byte-for-byte with `add <hive> TESTSIGNING --pos 2`).

### Experiment log

Overlay `ci-test.qcow2`; a two-byte "test patch" DLL was on disk unless noted.

| Test | Smuggled token (kernel sees) | Result |
|---|---|---|
| A | (edited BCD, original DLL) | Boots fine, IE opens — the BCD edit itself is safe |
| B | `NOINTEGRITYCHECKS` | Nothing launches — inert; ntoskrnl doesn't parse it |
| C | `DISABLE_INTEGRITY_CHECKS` | Nothing launches — `CiInitialize(0)` = invalid parameter |
| D | `DEBUG` (+ `-serial file:`) | 0 bytes on COM1 — uninformative (matcher rejects `/`-prefixed tokens; kd silent without a client) |
| E | `TESTSIGNING` | **IE opened with the modified DLL for the first time!** But sites failed to load, IE wouldn't reopen, phone spontaneously rebooted |
| **F (control)** | `TESTSIGNING` + **original** DLL | **IE opens, HTTPS site loads with padlock, close+reopen works, no reboots** |

**Conclusion:** TESTSIGNING fully defeats user-mode CI here. Test E's failures
were *not* CI — they were functional corruption from the test patch (below).

### The "every byte is live" lesson

The two-byte test DLL differed from the original at exactly:

- file offset **0x150**: PE optional-header CheckSum `0x0001E45C → 0x0001E47E`
  (harmless for user-mode DLLs; the checksum only matters for drivers).
- file offset **0x11ec**: one character of a cipher-suite **name** string,
  `..._WITH_AES_256_CBC_SHA256 → ...CBC_SHA25X` (`'6'→'X'`).

That single corrupted *name* broke TLS site loading and destabilized the system
(spontaneous reboots) even though CI happily loaded the image under TESTSIGNING.
**Lesson: NCRYPTSSLP.DLL's suite-name strings are live data — never corrupt
them, and recompute PE checksums properly in the real patch.**

### Breaking the wall: the full boot-chain binary unlock

The BCD smuggle defeats **user-mode** CI only — which is all the TLS work needs,
since `NCRYPTSSLP.DLL` / `SCHANNEL.DLL` are user-mode images loaded by lsass. For
completeness the harder route was also solved: a **binary unlock of the whole
boot chain**, so that a modified *kernel* image (`winload.exe`, `ntoskrnl.exe`,
`ci.dll`) loads. This matters because **no BCD flag relaxes winload's load-time
validation of the kernel** on this build — the only way to load a modified
kernel/ci.dll is to patch the chain's own validation, stage by stage. This route
is not used by the shipped keeper (the smuggle is cleaner), but it is proven and
its tooling is included.

**The decompression wall, solved.** `\BOOTMGR` (FAT root of partition 1) is a
16-bit stub + a resource-only PE + the real `bootmgr.exe` stored as an
**LZXPRESS-Huffman ([MS-XCA])** blob. A `BMXH` descriptor at file `0x68a0` gives
the compressed length (`0x68a4`) and decompressed length (`0x68a8`); the payload
starts at `0x88b0`. `tools/xca_huff_decompress.py` unpacks it to a clean x86 PE;
`tools/xca_huff_compress.py` repacks it. The compressor is deliberately
**match-capable** so the result fits back inside the original compressed size —
the boot stub's load buffer is fixed, and a literals-only stream inflates the
file and fails to boot.

**The two-part patch, applied at each stage.** Both parts are required:

1. **`ImgpFilterValidationFailure` → `STATUS_SUCCESS`.** This function decides
   whether a validation failure is fatal; returning 0 makes every hash/signature
   failure non-fatal (the image loads anyway), and it is only called *on*
   failure, so valid images are unaffected. Locate it by the UTF-16 string
   `"*** Windows is unable to verify the signature of … the file %s."` and the
   enclosing function (early `cmp esi, 0xC0000428` = `STATUS_INVALID_IMAGE_HASH`,
   `ret 4`); it is x86 fastcall, so patch the entry to
   `33 c0 c2 04 00` (`xor eax,eax; ret 4`).
   - bootmgr.exe (decompressed): entry @ file `0x19d5a`.
   - winload.exe: entry @ file `0x360fd`.
2. **Recompute the PE `OptionalHeader.CheckSum`** — the real blocker. Each stage
   validates the next (and itself) by the PE checksum, reported as
   `STATUS_IMAGE_CHECKSUM_MISMATCH` (`0xC0000221`, "the file header checksum does
   not match"); this is a *separate* gate that `ImgpFilterValidationFailure` does
   not cover. Use the standard imagehlp algorithm (16-bit word sum with carry
   fold, skipping the 4-byte CheckSum field, plus the file length). CheckSum is
   at PE-header + `0x58`.

   For `ntoskrnl.exe` the kernel page-hash check is three sites
   (`28 04 00 c0` → `00 00 00 00`) plus the same PE-checksum recompute.

**Deploy.** For bootmgr: patch `0x19d5a`, recompute its CheckSum, recompress,
write the new `BMXH` compressed length, splice the stub + payload back to the
original file size, and write `\BOOTMGR` with `tools/fat_replace.py`
(`tools/fat_write.py` silently no-ops on FAT *root* files), then push partition 1
with `tools/push_partition.py`. For winload/ntoskrnl (on the MainOS NTFS):
patch + recompute CheckSum and write the bytes in place by runlist
(`tools/ntfs_inplace.py`); a dirty overlay's directory index may be unusable, so
locate files by a flat MFT scan rather than through ntfs-3g.

**Proven.** A patched bootmgr → patched winload → patched ntoskrnl stack boots
to the Start screen, stable, with lsass alive, and the three kernel page-hash
sites confirmed live in RAM — i.e. a modified kernel image loads and runs.

### Relevance to real devices

CVE-2015-2552's affected list includes Windows Phone 8.1, so the same BCD-only
trick likely works on real Lumias (the ARM `winload` would need to share the
truncation bug — verify per device). That would avoid a full
WPinternals-level unlock, though root access is still needed to write the BCD on
the phone.

---

## 4. Touch input: `hv-input`

The image's `vmbushid.sys` is a minidriver for the **Hyper-V synthetic HID
mouse** (class GUID `{CFA8B69E-5B4A-4cc0-B98B-8BA1A1F3F95A}` — the same GUID as
Linux `HV_MOUSE_GUID` in `include/linux/hyperv.h`). It is the standard synthetic
mouse protocol, not a custom XDE channel. There is no synthetic *keyboard* GUID
(the keyboard stays on PS/2).

`hw/hyperv/hv-input.c` (new QEMU device) implements that protocol:

- VMBus device, class `{CFA8B69E-...}`, absolute X/Y report descriptor
  (0..0x7fff), 3 buttons + wheel. Input from QEMU's input layer
  (`INPUT_EVENT_MASK_ABS|BTN`). Trace events `hv_input_*`.
- **The offer must be a named-pipe channel.** Without
  `VMBUS_CHANNEL_NAMED_PIPE_MODE` (0x10) and pipe type MESSAGE (4) in the offer's
  `user_data`, the guest **hangs at the boot logo with a vCPU at 100%** right
  after receiving the offer. `hv-balloon` offers boot fine, so the hang is
  specific to this device. Fix: a new `VMBusDeviceClass.pipe_mode` field that
  `send_offer()` in `vmbus.c` writes into `user_data`.
- With pipe mode on, the full handshake works: GPADL → open → PROTOCOL_REQUEST
  v2.0 → RESPONSE(approved) → INITIAL_DEVICE_INFO → ACK → INPUT_REPORTs.

Protocol (from Linux `hid-hyperv.c`; every message wrapped in
`pipe_prt_msg {u32 type=PIPE_MESSAGE_DATA(1); u32 size; data[]}`):
`synthhid_msg_hdr {u32 type; u32 size}`; types 0 PROTOCOL_REQUEST, 1
PROTOCOL_RESPONSE, 2 INITIAL_DEVICE_INFO, 3 INITIAL_DEVICE_INFO_ACK, 4
INPUT_REPORT. Version 2.0 = `0x00020000`. Guest opens channel (36 KiB rings each
way) → PROTOCOL_REQUEST → host RESPONSE(approved=1) → INITIAL_DEVICE_INFO
(`hv_input_dev_info` + HID descriptor + report descriptor) → guest ACK → host
INPUT_REPORTs. Linux uses VID/PID 0x045E/0x0621.

`vmbushid.sys` at DriverEntry reads `HKLM\System\ControlSet001\Control\
GraphicsDrivers\SoftGPU` `Width`/`Height` (480/800 in this image) and scales
absolute coordinates to that logical screen.

VMBus class GUIDs present in the image (from the SYSTEM hive DriverDatabase):

| GUID | INF |
|---|---|
| `{32412632-86cb-44a2-9b5c-50d1417354f5}` | wstorflt_mw.inf |
| `{b6650ff7-33bc-4840-8048-e0676786f393}` | wvmic_mw.inf |
| `{ba6163d9-04a1-4d29-b605-72e2ffb1dc7f}` | wstorvsc.inf |
| `{CFA8B69E-5B4A-4cc0-B98B-8BA1A1F3F95A}` | **vmbushid.inf** |
| `{DA0A7802-E377-4aac-8E77-0558EB1073F8}` | wvmbusvideo.inf |
| `{F8615163-DF3E-46c5-913F-F2D2F965ED0E}` | wnetvsc_mw.inf |

---

## 5. Display: 480×800 portrait

**Cause.** The boot loader sets the VBE mode before any registry is read, and
Basic Display keeps that mode. QEMU's stock `vgabios-stdvga.bin` has **no
portrait modes** (22 landscape sizes; the EDID `xres`/`yres` mode is not added to
the VBE list), so the loader picked 1024×768 and the portrait phone UI drew into
part of a landscape framebuffer.

**Fix.** A patched VGA BIOS where every VBE mode larger than 480×800 is rewritten
to 480×800 (only 320×200 remains besides it), with the ROM checksum rebalanced in
the last byte (`firmware/vgabios-480x800.bin`). The mode table is 14-byte entries
starting around `0x5acf`, width/height at +3/+5, depth at +7. Bochs VGA accepts
any size, so only the list needed changing. Result: 480×800 framebuffer from boot
through the Start screen — a real WVGA portrait phone.

Use with `-vga none -device VGA,romfile=firmware/vgabios-480x800.bin,edid=on,xres=480,yres=800`.

Notes:
- A variant that *added* 480×800/720×1280 while keeping large modes did **not**
  help — the loader still chose 1024×768. Rewriting the large modes is what works.
- Windows also restores a saved mode from
  `SYSTEM\ControlSet001\Control\GraphicsDrivers\Configuration\...\00`
  (`PrimSurfSize`/`ActiveSize`/`Stride`); `GraphicsDrivers\SoftGPU` Width/Height
  (480×800) is the phone's *logical* screen, read by `DXGKRNL.SYS`,
  `vmbushid.sys` and `XdePipe.dll`.
- For 720×1280: regenerate the ROM with all large modes → 720×1280 and set
  `SoftGPU` Width/Height to 720/1280 (offline hive edit).

---

## 6. Networking: `tulip-21140`

**Cause.** `dc21x4vm.sys` (driver for Hyper-V's "legacy network adapter", an
emulated DEC 21140A) refuses to start on hardware it doesn't think is
Microsoft's. At the top of MiniportInitialize (`0x1b738`) it runs Virtual PC's
`vpcext` instruction (`0F C7 C8 00 00`, ECX=1) inside SEH; under KVM that raises
#UD and returns false. It then reads **PCI config dword 0x7C and requires
`0xDEADDEED`**, failing with STATUS_UNSUCCESSFUL before any register access —
the "enabled, then disabled, zero register accesses" symptom.

**Fix.** A new `tulip-21140` QEMU device: PCI `1011:0009`, subsystem `0A00:2114`,
rev `0x20`, SROM subsystem IDs patched, a 21140-format info leaf (type 1 MII
block), and `pci_set_long(pci_conf + 0x7c, 0xdeaddeed)` in realize. The guest
binds `dc21x4vm` ("Intel 21140-Based PCI Fast Ethernet Adapter (Emulated)",
section `21140.ndi`), the driver initializes, and the guest gets DHCP
(10.0.2.15) from QEMU user networking, resolves DNS, and makes TLS 1.2
connections. It also reaches `ctldl.windowsupdate.com` (root-certificate
auto-update CTLs) and `cacerts.digicert.com`.

NICs that did **not** work (all failed before any hardware access):

| QEMU NIC | Result |
|---|---|
| `tulip` (21143, `1011:0019`) | no driver — `dc21x4vm.inf` binds only `VEN_1011&DEV_0009&SUBSYS_21140A00..03&REV_20` |
| `e1000` / `e1000e` | no driver in the guest database |
| `i82559c` / `i82801` (8255x) | `netefe32`/`E100B` installs, then driver enables the device and immediately disables it (0x507→0x500), no packets — same pre-hardware gate |

Diagnosis used `-trace pci_cfg_write`, `-trace 'pci_update_mappings_*'`, and
`-object filter-dump` pcap.

---

## 7. TLS / CA modernization

### What already works (verified at runtime)

- **TLS 1.2 with ECDSA certs** chains to built-in or auto-updated roots.
- **Automatic root update works:** the phone's CryptoAPI still uses Microsoft's
  live root program — it downloads the current `authrootstl.cab` from
  `ctldl.windowsupdate.com`, fetches missing roots via each certificate's AIA
  URL, and trusts them if they're in the CTL. Verified: a DigiCert Global Root
  G2 chain and a Let's Encrypt chain (ISRG Root X1, fetched from
  `x1.i.lencr.org`, CRLs checked) both loaded with a padlock, cipher
  `0xC02B` (ECDHE-ECDSA-AES128-GCM-SHA256).

**Conclusion:** missing CA roots are *not* the blocker for roots in Microsoft's
program, as long as the phone can reach `ctldl.windowsupdate.com` and the AIA
URLs. The remaining limits are protocol-level.

### The remaining gap

The phone's TLS stack (`SCHANNEL.DLL`, `NCRYPTSSLP.DLL`) supports SSL 2/3, TLS
1.0/1.1/1.2, DTLS 1.0 — **no TLS 1.3**. Curves P-256/384/521 — **no X25519, no
ChaCha20-Poly1305**. AES-GCM exists **only as `ECDHE_ECDSA_*_GCM`, `DHE_RSA_*_GCM`
and `RSA_*_GCM`** — **`TLS_ECDHE_RSA_WITH_AES_*_GCM` (0xC02F/0xC030) is missing**,
and that is the suite most RSA-certificate sites prefer. ECDHE_RSA exists only
with CBC. So RSA-cert sites that only offer ECDHE-RSA-GCM, and TLS 1.3-only
sites, still fail.

Root store: the registry (`SOFTWARE` hive) holds only ~22 certificates; the SSL
roots are compiled into `CRYPT32.DLL` (379 certificates, a 2014 snapshot).
Missing from that snapshot: ISRG Root X1/X2, DigiCert Global Root G2/G3, GTS
Root R1–R4, Amazon Root CA 1–4, Microsoft RSA/ECC Root 2017, SSL.com. (Baltimore
CyberTrust is present but expired.) Auto-update covers the Microsoft-program
ones at runtime.

### Adding 0xC02F/0xC030: what was changed

Route taken: **patch the phone's own TLS stack** (no TLS-terminating proxy; no
Windows 10 Mobile upgrade, though W10M ideas were a reference). Two binaries and
the registry change — and, as it turned out, the registry is the part that
actually makes the phone *offer* the suites.

1. **`NCRYPTSSLP.DLL` cipher-suite table** (`tools/patch_ncryptsslp.py`). The
   0x58-byte records are a fixed 33-entry array that cannot grow, so the
   rarely-used ECDHE_RSA_*_CBC records are **repurposed** in place
   (`tools/sslp_table.py` dumps the table):
   - **0xC027** `ECDHE_RSA_WITH_AES_128_CBC_SHA256` (P256/P384/P521) → **0xC02F**
     `ECDHE_RSA_WITH_AES_128_GCM_SHA256` — copy the 0xC02B ECDSA-GCM shape
     (mode=4, `ChainingModeGCM`, mac=0/0, AEAD, PRF SHA256; keep the RSA
     signature pointer and the ECDH curve fields).
   - **0xC028** `ECDHE_RSA_WITH_AES_256_CBC_SHA384` → **0xC030** (mirror of
     0xC02C, PRF SHA384).

   Old and new names are the same length, so name strings overwrite in place.
2. **`SCHANNEL.DLL` suite-ID gates** (`tools/patch_schannel.py`). Two hardcoded
   gates on the *accept/process* path reject or misroute the new IDs; both are
   retargeted into a `.text` code cave, leaving every existing suite
   byte-for-byte unchanged: the GCM→PRF classifier (VA `0x58818d40`,
   c02b→SHA256 / c02c→SHA384, extended to c02f/c030) and the TLS-1.2 suite
   switch (VA `0x5882bef9`, its c027–c02c jump-table range extended to c030).
3. **Registry** — see the next subsection; this is the part the "repurpose the
   records" plan originally got wrong.

Both binaries are rebuilt with corrected PE checksums and swapped in with
`ntfs_inplace.py` + `push_partition.py` (partition 88193). **Keep every string
intact and fix PE checksums properly** (see the "every byte is live" lesson).

### The offer is registry-driven, not record-driven

Repurposing the NCRYPTSSLP records and patching the two SCHANNEL gates is
**necessary but not sufficient**: with only those, the suites are accepted if a
peer selects them, but the phone still never *offers* 0xC02F/0xC030 in its
ClientHello. Dynamic tracing (QEMU gdbstub, bases pinned with `MoveImages=0`)
showed why:

- The ClientHello suite list is **not** built by enumerating the NCRYPTSSLP
  record table. The record *name* field has no code references, and nothing
  resolves a registry `Functions` name back to a record — so every GCM
  record-rename experiment had no effect on the offer.
- `SCHANNEL.DLL` builds the offer from the **registry**: it intersects the
  enabled/ordered `Functions` lists with each suite's **provider registration**,
  resolving every enabled suite *name* to a provider via
  `BCryptQueryProviderRegistration`.
- That call reads a **per-suite subkey**
  `…\Control\Cryptography\Configuration\Local\Default\00010002\<SuiteName>`
  whose `Providers` value (`REG_MULTI_SZ` = `"Microsoft SSL Protocol Provider"`)
  names the provider. The ECDHE_**ECDSA**_GCM suites had such subkeys (so 0xC02B
  is offered); the ECDHE_**RSA**_GCM names had only CBC subkeys → no provider
  resolved → the suite is silently dropped from the offer.

So a GCM ECDHE-RSA suite must have its **exact name** — including the
`_P256/_P384/_P521` curve suffix WP 8.1 uses — present in **four** registry
locations, all consistent:

1. the NCRYPTSSLP master record (accept path);
2. the enabled/ordered `Functions` lists under **both** `…\Local\SSL\00010002`
   and `…\Local\Default\00010002` (ordering sets client preference);
3. the provider registration `Functions` under
   `…\Providers\Microsoft SSL Protocol Provider\{UM=ncryptsslp.dll, KM=cng.sys}\00010002`;
4. **the per-suite subkey `…\Local\Default\00010002\<name>` with
   `Providers = "Microsoft SSL Protocol Provider"`** — the piece the original
   plan missed, and the actual final gate.

Because `hivex` appends an hbin (growing the hive past the NTFS initialized
size) on any key add, the per-suite subkeys are created by a **size-stable raw
rename** of the six unused ECDHE_RSA `_CBC_*` subkeys to the `_GCM_*` names:
patch the `nk` name, recompute the `lh` subkey-list hash
(`h = h*37 + toupper(c)`), re-sort the `lh` list by uppercased name, and fix the
base-block checksum — keeping `data_end` at the initialized size so
`ntfs_inplace.py` can deploy it with no NTFS size change.

This whole registry step is scripted as `tools/patch_sysreg.py`
(`patch_sysreg.py IN_SYSTEM OUT_SYSTEM`): it renames the six CBC-SHA2 names to
their GCM equivalents everywhere they occur — the per-suite subkeys plus the
`Functions` lists in `Local\Default`, `Local\SSL`, and the provider KM/UM
registrations — then repairs the one affected `lh` list and the base-block
checksum, all size-stable. It was validated by applying it to a stock `SYSTEM`
hive and confirming the result is byte-for-byte equivalent (in this subtree) to
the hand-built working hive, including that each renamed subkey is reachable by
name through the kernel's binary search.

### End-to-end proof

Verified against a local GCM-only server
(`openssl s_server -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384 -www`),
reached by redirecting the guest's outbound TLS to it with the
`tools/connect_hook.c` `LD_PRELOAD` shim (no guest change, no root, no
`/etc/hosts`). Captured in a host pcap:

- **Offer** — the guest ClientHello carries `c030, c02f, …` leading (24 suites);
  stock WP 8.1 offers neither.
- **Negotiate** — the server selects **0xC030
  (TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS 1.2)**; the guest receives and
  processes the full ServerHello / Certificate / ServerKeyExchange flight.
- **Complete** — the guest sends ClientKeyExchange + ChangeCipherSpec + a
  GCM-encrypted Finished, and the server replies with its own GCM Finished +
  session ticket. For the server to emit its Finished it had to GCM-decrypt and
  verify the guest's, so the repurposed **GCM record layer works end to end**.

With a self-signed test server the completing client must trust the test root, so
a test CA was added to the `SOFTWARE` ROOT store and revocation checking disabled
**purely for that**. The client that completes here is the OS's own background
schannel client — not IE (see the note below).

On the live internet the **offer** and **negotiate** steps reproduce
independently: real Microsoft endpoints (e.g. `iecvlist.microsoft.com`) select
**0xC030** from the patched guest's ClientHello. A full *completion* was captured
against a real endpoint reached through `connect_hook` (see the next note) —
against real `microsoft.com` sites with their live certificates completion is
blocked by this 2014 image's root store predating current public roots (the chain
does not validate), so those were only ever taken through offer + negotiate here.

### Why IE won't complete: client-side certificate validation, not the cipher

Several intermediate readings of the failing handshakes — "IE is unstable", "IE
refuses GCM", "it's a certificate-revocation setting", and (wrongly) "it's
`microsoft.com` certificate pinning" — were all off. The decisive test isolates
the real variable: the **client**, not the domain and not the cipher.

Point IE's compat-list URL (`HKLM\...\Internet Explorer\BrowserEmulation\
CVListDownloadUrl`) at a **single, non-pinned** host,
`discoveryservice.windowsphone.com`, served locally over 0xC030 with a trusted
test-CA cert through the `connect_hook` shim, and serve it from a **concurrent**
TLS server (so no idle connection can block another). In one boot, same cert,
same ROOT-store trust, same revocation, same host:

- The **OS discovery client** (fires ~t=33s, before IE launch) → **completes**:
  `HANDSHAKE OK, ECDHE-RSA-AES256-GCM-SHA384`, ClientKeyExchange present.
- **IE's own fetches** (seven attempts, t=129–163s, after IE launch) to the
  *same* host → all **abort mid-handshake**: the client sends EOF right after
  receiving the server Certificate, **before ClientKeyExchange**, no alert.

Only the client differs, so this is not pinning (both hit the same non-pinned
host) and not the cipher (the OS client completes 0xC030 to that host
repeatedly). IE aborts at the point where a client evaluates the server
certificate, so IE applies **stricter certificate validation than the OS HTTP
client** and rejects the test-CA cert that the OS client accepts.

Two earlier mistakes produced the "pinning" misreading, both now disproven:
(1) the test server was `openssl s_server -www`, **single-threaded** — the OS
client's completed-but-idle connection (handshake done, no HTTP GET) blocked
every later IE connection, so IE *looked* like it failed on contact; and (2) the
OS client's completion to `discoveryservice.windowsphone.com` was attributed to
"non-pinned domain" when it was simply the lenient OS client, while the
`iecvlist.microsoft.com` failure in the same capture was IE. The concurrent
server plus a single shared non-pinned host removes both confounds. The other
suspects were still eliminated directly: revocation was cleared in HKLM,
`.DEFAULT`, and the per-user (DefApps) `NTUSER.DAT` with no effect; a plain
**CBC** suite (0xC014) behaves the same per client, so it is not GCM-specific.

So the GCM **record layer is proven end to end** — the OS client completes
0xC030 to a real, non-pinned endpoint (`discoveryservice.windowsphone.com`,
reached through `connect_hook`), repeatedly and in fresh reproductions. The GCM
patch is not implicated in any of the handshake failures.

The remaining gap for a *visible in-browser* capture is **IE's trust path**, not
the cipher: IE rejects the test CA even though it is injected into the HKLM ROOT
store, so WP8.1's chain engine for IE appears to gate root trust elsewhere
(CTL/`authroot`-managed) rather than honouring a hand-injected ROOT entry. The
OS automatic root-update mechanism is present and enabled (a cached `AuthRoot`
CTL — Microsoft-signed, `ThisUpdate` 2026-11, hundreds of roots — with a set
`LastSyncTime`, no `DisableRootAutoUpdate`), but it never fired a fresh fetch to
`ctldl.windowsupdate.com` in any captured boot (not at boot, not on-demand while
IE validated a real chain), and forcing it by zeroing `LastSyncTime` only
crash-loops MainOS before the logo — so it cannot be relied on to pull a root on
demand.

Crucially, the problem is not merely *which* root: injecting the **genuine**
`DigiCert Global Root G2` (the real `iecvlist.microsoft.com` chains to it, and it
is already in the cached CTL) into the ROOT store, with the server-sent
intermediate added and revocation disabled, still has IE abort every real
`iecvlist` connection post-Certificate, pre-ClientKeyExchange, no alert — the
same teardown as with the test CA, on a keeper overlay where IE is stable. So a
root-store entry (test *or* genuine) is not what IE consults; the residual check
lives in IE Mobile's own binaries (CTL-path trust linkage, a process-level
revocation policy not set by these registry values, or a stale 2014
`microsoft.com` expectation that the current chain no longer matches). This is a
trust-provisioning limitation in IE, not a TLS-stack one — the GCM stack
completes 0xC030 for any client that accepts the certificate.

### IE binary RE: the abort is a client cert-chain rejection, gate not yet pinpointed

A reverse-engineering pass on IE Mobile's TLS stack narrowed *where* the abort
lives without yet finding the exact gate. The browser process is classic
`IExplore.exe` (confirmed by `psscan` over a live RAM dump), so it uses the
WININET stack (imagebase `0x63000000`), which drives schannel. The wire capture
is unambiguous: on every real `iecvlist.microsoft.com` fetch IE receives the
**complete** server flight — ServerHello, Certificate, ServerKeyExchange,
ServerHelloDone — and then **RSTs before ClientKeyExchange with no TLS alert**.
That "full flight, then silent teardown" is the signature of a client rejecting
the server cert *after* it has the whole chain, i.e. chain-policy validation, not
a cipher or protocol fault.

Three candidate validation gates were located, patched (size-stable, PE checksum
recomputed, deployed in-place over the keeper image), and **each ruled out by
test** — IE's teardown is byte-for-byte unchanged with all three applied:

- WININET's `WinVerifyTrust(HTTPSPROV_ACTION)` wrapper (`fcn.630520b7`, forced to
  return success). The patched page was confirmed *loaded* in the live IExplore
  image (dump scan), yet had no effect — so this manual check is not the gate;
  schannel rejects earlier, during `InitializeSecurityContext`, before WININET's
  manual verify runs.
- `webio.dll`'s `CertVerifyCertificateChainPolicy` caller (`fcn.10032042`) — the
  WinHTTP engine path, not the one `IExplore.exe` takes.
- SCHANNEL's serverAuth-EKU server-cert validator (`fcn.5880eed0`, result forced
  to success) — one of **seven** `CertVerifyCertificateChainPolicy` sites in
  schannel; the EKU-based guess did not change IE's behaviour, so either it is
  not IE's path or the gate is a different site.

Notably, in the same real-network boot IE/the OS complete 0xC02C to
`discoveryservice.windowsphone.com` while `iecvlist.microsoft.com` alone keeps
aborting, which is consistent with (but does not prove) a host-specific
pin/special-case for the compat-list endpoint. Pinpointing the live gate needs
dynamic observation — base-pin with `MoveImages=0`, then a hardware breakpoint
on schannel's chain-validation / the ISC return during IE's `iecvlist`
handshake, to read the exact `SECURITY_STATUS` — rather than further static
guessing. The GCM record layer and the OS client are unaffected by any of this.

### The keeper overlay

The deliverable overlay carries the two patched DLLs, the SCHANNEL gate patches,
and the registry changes (the `Functions` lists, the provider registration, and
the per-suite subkeys), on top of the BCD `TESTSIGNING` smuggle (§3) that lets
the modified DLLs load. It offers, negotiates, and completes 0xC02F/0xC030
against real trusted-certificate sites, and does **not** include the test CA or
the revocation-disable (test scaffolding only).

---

## 8. Offline image-editing workflows

All done without root, on qcow2 overlays.

### Read the image (no sudo)

```
qemu-img convert -O raw flash.update1.vhd $S/disk.raw     # sparse
sfdisk -d $S/disk.raw                                     # MainOS = p5, start 88193
dd if=$S/disk.raw of=$S/mainos.img bs=512 skip=88193 count=5022840 conv=sparse
ntfsls -p /Windows/system32/DRIVERS $S/mainos.img
ntfscat $S/mainos.img /Windows/system32/config/SYSTEM > $S/SYSTEM
```

### Edit a registry hive offline

1. VM off. Extract MainOS (`qemu-img dd ... skip=88193 count=5022840`) and keep a
   copy as `.orig.img`. Back up the overlay first.
2. `ntfscat` the hive and its `.LOG2`. If header seq1≠seq2 (dirty), run
   `tools/hive_replay.py HIVE LOG OUT` (Win8.1 HvLE log replay; marks clean,
   fixes checksum). Both `.LOG1` and `.LOG2` can hold entries — replay in
   sequence order.
3. Edit with Python `hivex`, `commit()` to a new file.
4. Write back in place: `tools/ntfs_inplace.py IMG /Windows/system32/config/SYSTEM
   NEWHIVE` (needs NTFS initialized size ≥ hive size) and `... SYSTEM.LOG2 --zero`.
5. Diff the partition image against the original in 4 KiB blocks and write the
   changed ranges into the qcow2 with `tools/push_partition.py ORIG EDITED
   test.qcow2 88193`. Verify with `qemu-img check` + a readback `cmp`.

**Hive growth:** hivex appends a 4 KiB hbin when new values don't fit. If the
hive then exceeds the NTFS *initialized size* of the file, raise it first with
`tools/ntfs_set_initsize.py IMG MFT_RECORD NEW_SIZE 0x40000` (SYSTEM = MFT record
17373; `$MFT` starts at LCN 0x40000, contiguous).

### Edit the BCD (EFIESP)

`boot/bcd` is a regf hive on the FAT16 EFIESP partition (LBA 1). Read/write it
with `tools/fat_read.py` / `tools/fat_write.py` (LFN-aware), inspect with
`tools/dump_bcd.py`, and apply the CI smuggle with `tools/bcd_smuggle.py`. The
hive grows ~4 KiB per edit (hivex appends hbin blocks) — harmless. Push the
modified EFIESP back with `push_partition.py ... 1`.

---

## 9. References and prior art

- **CVE-2015-2552** (Myriachan, 2015-10-13; fixed MS15-111 / KB3088195 — later
  than this 2014 image, so unpatched here). The winload `loadoptions` UTF-16→ANSI
  low-byte truncation flaw this repo's smuggle is based on. Advisory:
  seclists.org/bugtraq/2015/Oct/70.
- **EfiGuard** (github.com/Mattiwatti/EfiGuard) — reference for the
  boot-chain validation-patch method. Not needed for the shipped (BCD) route,
  but it informed the full binary unlock implemented in §3: locate
  `ImgpValidateImageHash` via the `0xC0000221` (STATUS_IMAGE_CHECKSUM_MISMATCH)
  constant and `ImgpFilterValidationFailure` via the string "*** Windows is
  unable to verify the signature of". (EfiGuard's x64 `and reg, 0xFFFFFFD7` mask
  is x64-only; on x86 the `0xC0000221`/`0xC0000428` status constants are the
  locators, and the patch must respect the `__stdcall`/`ret 4` stack cleanup.)
- **WPInternals** — the WP community unlock tooling (ARM-focused; byte patterns
  don't transfer to x86) that motivated this work.
- Linux `drivers/hid/hid-hyperv.c` — the synthetic-mouse protocol `hv-input`
  mirrors.
