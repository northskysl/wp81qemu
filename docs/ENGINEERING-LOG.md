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
integrity is defeated with a BCD edit only** (smuggled `TESTSIGNING`, see §6),
so modified system DLLs load. The functional TLS patch (adding
`TLS_ECDHE_RSA_WITH_AES_128/256_GCM`) is the remaining work; everything blocking
it is now resolved.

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
  BIOS), and it does not self-verify. **However its code is compressed** (only a
  `.rsrc` section is readable in-file), so its `ImgpValidateImageHash` cannot be
  patched statically. This is the "wall" for the binary-patch route.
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

### The plan (unblocked by the CI defeat)

Chosen route: **patch the phone's own TLS stack** to add 0xC02F/0xC030. (No
TLS-terminating proxy; no Windows 10 Mobile upgrade, though W10M code/ideas may
be backported.) Three places need changing:

1. **`NCRYPTSSLP.DLL` cipher-suite table** (data-driven): 0x58-byte records
   starting near file offset `0x20b4` (`tools/sslp_table.py` dumps it; 33 records,
   ends `0x2c0c`, string pool follows). Fields: suite ID, name ptr, cipher
   name/ALG (AES/0x6611), key bits, key/block length, mode (4=GCM, 0=CBC),
   chaining mode (`ChainingModeGCM`), MAC hash name/ALG/length, [12] (5=AEAD),
   key-exchange name (`ECDH_P256` etc.), protocol mask `0x3000a`, key-exchange
   strength, **signature type (`RSA`/`ECDSA`)**, curve ID (23/24/25), PRF hash.
   ECDHE_RSA_GCM = copy an ECDHE_ECDSA_GCM record, set the signature pointer to
   `RSA`, new ID and name. The table can't grow in place, so **repurpose** the
   rarely-needed records:
   - **0xC027** `ECDHE_RSA_WITH_AES_128_CBC_SHA256` (@ `0x29fc/0x2a54/0x2aac`,
     P256/P384/P521) → **0xC02F** (copy the 0xC02B ECDSA-GCM-AES128 shape:
     mode=4, `[8]`=ChainingModeGCM, mac=0/0, [12]=5, prf SHA256; keep RSA sig +
     ECDH curve fields).
   - **0xC028** `ECDHE_RSA_WITH_AES_256_CBC_SHA384` (@ `0x2b04/0x2b5c/0x2bb4`) →
     **0xC030** (mirror of 0xC02C: prf SHA384).

   The old and new names are the same length (37 chars), so names overwrite in
   place — no relocation needed.
2. **`SCHANNEL.DLL` hardcoded suite-ID checks:**
   - VA `0x58818d40`: GCM suites → PRF hash: `{0x9c,0x9e,0xc02b}`→SHA256 and
     `{0x9d,0x9f,0xc02c}`→SHA384. Add c02f/c030 (code cave).
   - VA `0x5882bef9`: suite switch (TLS 1.2-only suites): ranges c013–c014,
     c023–c024, 9c–9f, and a jump table for c027–c02c (`sub eax,0xc027; cmp
     eax,5`). Extend the range to c030.
3. **Registry:** replace the old CBC names with the new GCM names in `Functions`
   under `HKLM\SYSTEM\...\Control\Cryptography\Configuration\Local\Default\00010002`
   and `...\SSL\00010002` (ordering sets client preference). SYSTEM hive = MFT
   record 17373.

Then swap the DLLs (`ntfs_inplace.py`), push partition 88193, boot, and test
against an RSA-cert site that only offers ECDHE-RSA-GCM (verify the negotiated
suite in a host pcap), plus regression on known-good sites. **Keep every string
intact and fix PE checksums properly** (see the "every byte is live" lesson).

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
  `ImgpValidateImageHash` → `xor eax,eax; ret` patching method (not needed for
  the BCD route; kept in case a *kernel* patch is ever required). Locates the
  function via the `mov REG32, 0xC0000221` (STATUS_IMAGE_CHECKSUM_MISMATCH) +
  `and REG32, 0xFFFFFFD7` constants; `ImgpFilterValidationFailure` via the string
  "*** Windows is unable to verify the signature of".
- **WPInternals** — the WP community unlock tooling (ARM-focused; byte patterns
  don't transfer to x86) that motivated this work.
- Linux `drivers/hid/hid-hyperv.c` — the synthetic-mouse protocol `hv-input`
  mirrors.
