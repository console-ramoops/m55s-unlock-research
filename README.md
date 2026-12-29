# m55s-unlock-research

Static audit of bootloader-unlock feasibility on the Galaxy
M55s: applicability of the `toolsfv` method
(CVE-2026-25302, published for SM-S928B and SM-F956B) and of
Samsung SVE-2026-3546 / CVE-2026-21155 to the SM7450
platform.

## Device facts

| Item | Value |
| --- | --- |
| Model | Samsung Galaxy M55s 5G, `SM-M558B` |
| Codename | `m55xq` |
| SoC | Qualcomm SM7450 (Snapdragon 7 Gen 1, `taro`) |
| Firmware | `M558BXXS3DZH1` |
| Android / One UI | 16 / 8.5 (`BP4A.251205.006`) |
| Bootloader binary (bit) | 3 |
| Security patch level | 2026-08-05 |
| Bootloader state | Locked (`ro.boot.flash.locked=1`, verified boot green) |
| Warranty bit | 1 |
| OEM unlocking toggle | Absent (One UI 8 behaviour) |
| Root used for recon | KernelSU (`su`, uid 0); read-only dumps only |

Partition layout (relevant subset): `imagefv` present
(`sde22`, 10 MiB); `toolsfv`, `catefv` and `testparti`
absent from every GPT entry on every LUN. The `sde` GPT
(4 KiB logical blocks) uses 39/44 entries with no gaps and
ends with a 320 MiB `pad` partition.

## Summary

- The `toolsfv` method cannot be ported to this device:
  there is no `toolsfv` partition, and no
  `QuestLoadDebugToolsFv` loader was found in the
  decompressed `uefi`/`abl`/`imagefv` volumes.
- SM7450 is not in CVE-2026-25302's affected list
  (286 products).
- The CVE-2026-21155 Odin-handler primitive does not
  exist in this ABL: the `0x66` compressed path aliases
  the raw receiver, SecAuth + EnhanceCheck gate the
  sparse writer, and the PIT/sparse parsers are bounded
  at every site audited. A three-build diff
  (CZB4/DZH1/DZK2) confirms the Nov-2026 patch left
  `Odin.efi` code unchanged (11 string bytes only).
- No bootloader-unlock method was found for binary 3.
  Temporary root (`su`) does not constitute an unlock;
  verified boot remains enforcing.

## 1. `toolsfv` / CVE-2026-25302

The published SM-S928B/SM-F956B method writes an older
signed ABL, repacked as an outer firmware volume, into
`toolsfv`, which `QcomBds`/`QuestLoadDebugToolsFv` loads
before `abl` checking volume shape only.

Findings for SM-M558B:

- **No partition.** Enumerating sysfs `PARTNAME` across all
  LUNs and parsing the `sde` GPT directly shows no
  `toolsfv` entry anywhere. `imagefv` exists but is a
  different partition and is untouched by the method.
- **No loader code.** Decompressing the `uefi` inner FV
  (guided section `1d301fe9-…`) and extracting `QcomBds`
  shows `toolsfv` only as a firmware-region name in
  memory-map accounting (`tools.fv`/`FV Region`,
  `toolsfv`/`TestFV Region`, `ABOOT FV`). A Capstone xref
  scan found no code reference to the `toolsfv` string,
  and `QuestLoadDebugToolsFv` /
  `MountDesiredFVFromPartition` occur zero times in the
  decompressed corpus (~70 MB across `uefi`, `abl`,
  `imagefv`).
- **Not in the CVE's affected list.** Qualcomm's record
  for CVE-2026-25302 lists 286 affected products including
  SM7325P and SM8650Q; SM7450 (and SM8450/SM8475) are
  absent. SM7325P is a different chip (Snapdragon 778G+).

Carving a `toolsfv` entry out of `pad` would be
mechanically possible (free GPT entries, recomputable
CRCs) but pointless without loader code, and would risk
a hard brick if XBL verifies the GPT. It was not
attempted.

## 2. CVE-2026-21155 / SVE-2026-3546 (Odin handler)

Samsung describes an out-of-bounds write in the
bootloader reachable by a physical attacker, patched in
SMR Nov-2026. The device patch level (2026-08-05)
predates the fix, so applicability was audited directly
in `Odin.efi` (962,560 bytes, extracted from the ABL
inner FV `046fae99-…`; same `Sec_Auth_Odin.c`
`QcomModulePkg` module as the SM-S928B audit).

Command map (jump table at `0x732a0`):

| Cmd | Handler | Role |
| --- | --- | --- |
| `0x64` | `0x5700` | session / version / sizes |
| `0x65` | `0x5798` | PIT transfer |
| `0x66` | `0x57c8` | XMIT data receive |
| `0x67` | `0x585c` | commit/flash entry |

Method: 172,032-instruction Capstone sweep with skipdata;
positive controls `LOKE` (xref `0x5604`) and
`Xmit Completed` (`0x5f70`) resolve correctly.

Findings:

- Dispatcher structure matches the SM-S928B audit:
  0x400-byte frames, cmd−`0x64` ≤ 6, `0x66` sub-dispatch
  bitmask `0x21/0x44/0x88` (subs 2/6 share the raw data
  receiver, 3/7 share the finalizer, >7 rejected).
- No decompressor in the handler: `mdcompress`,
  `Uncompressed BlkSize > 1MB`, `BlkSize(%d) != ret(%d)`
  and `zlib compression` have zero code xrefs (orphan
  strings, as on SM-S928B). The Exynos LK PoC's
  decompression-cursor sink is absent.
- Data-path bounds: state ∈ {0, 5} required, arg0 <
  `0x6400001`, chunk bit-31 reject, offset clamped to
  `0x6400000`, USB read into `buffer + offset` only.
- Flash function `0x468c`: SecAuth return 0 = pass,
  4 = `AUTH_LATER` (defer flag `[x27+0x28]=1`, prints and
  loops back to `0x46bc` to re-extract/re-verify; no
  fall-through to writing), other = fail (error −5,
  abort). EnhanceCheck return 0 is additionally
  required. Only the combined pass path (`0x4c04`)
  reaches the writers: sparse write `0x3038` at `0x5138`
  or the raw/helper path at `0x5168`, by partition type.

The public PoC is specific to Exynos S5E8825 LK (it
derives all addresses from that platform and fuses OTP
KEY2 state); it does not apply to this Qualcomm ABL.

### Patch diff: CZB4 vs DZH1 vs DZK2

BL-only packages were compared offline (no device
flashing): `M558BXXS3CZB4` (first binary-3 build,
2026-02), `M558BXXS3DZH1` (device, 2026-08), and
`M558BXXS3DZK2` (SMR Nov-2026, built 2026-11-20).
`Odin.efi` (FFS GUID `aba3b456-…`) is 962,560 bytes in
all three.

- CZB4 vs DZH1: 635,761 differing bytes (66.0%) at
  identical size and instruction count (172,032) — a
  full rebuild/relink between February and August 2026.
  The audit checks above were repeated on CZB4 with
  identical outcomes (controls resolve, decompression
  strings orphaned, same `0x21/0x44/0x88` dispatch);
  CZB4 `uefi` likewise contains no `QuestLoad…` string.
- DZH1 vs DZK2: **11 differing bytes**, all in strings —
  the build timestamp at `0x73082` (`Aug 14 2026
  13:22:08` → `Nov 20 2026 13:54:57`) and the version
  string at `0x749e4` (`DZH1` → `DZK2`). The Odin code
  is byte-identical across the patch boundary.

The Nov-2026 patch therefore did not modify the Odin
module. For context: DZK2 `QcomBds` relinked (17% bytes
differ, `QuestLoad…` still absent) and DZK2
`LinuxLoader` grew by one block (1,802,240 → 1,806,336
bytes) with unchanged anchor strings. If the patch
touched the Qualcomm BL at all, it is in that relink
noise (or, more likely, in the Exynos `s-boot` only);
function-level LinuxLoader comparison remains open (§4).

## 3. Sparse and PIT parsers

- Sparse writer (`0x3038`, helper `0x2620`): checked-add
  on the image offset, CRC/FILL bogus-size checks, and
  chunk-vs-partition size checks are present at sampled
  sites. `Write/Dload Buffer overflow!` strings are
  orphans (zero xrefs). Reachable only downstream of
  the SecAuth gate in §2.
- PIT receive (`0x65/2` @ `0x5e28`): the 32-bit
  `index * 500` arithmetic was investigated as a wrap
  candidate. The accept path (`0x6448`) uses the same
  wrapped product for both the ≤ `0x8000` check and the
  destination pointer (`base + zext(product)`), so the
  truncation is consistent and no out-of-bounds write
  results. Adjacent PIT paths validate
  `(index − 0x201) >> 9 < 0x3f` or `1 ≤ arg0 ≤ 0x8000`.

## 4. Open leads

- LinuxLoader fastboot/BOTA parsers (`LinuxLoader.efi`,
  1.8 MiB): strings inventoried, code not yet audited.
- Finalize worker beyond `0x6550` (verification worker
  internals, PLT helpers).
- Function-level DZH1↔DZK2 diff of `LinuxLoader`
  (+4096 bytes in DZK2; byte diff is dominated by
  relink noise, so anchor-based comparison of the ELF
  image-loader bounds checks is required).
- `apdp` debug-policy partition is an encrypted blob; a
  `toolsfv` policy gate there cannot be excluded from
  strings alone.

## 5. Methodology and safety

Read-only partition dumps (`dd` with `su`) followed by
offline static analysis only: `uefi-firmware-parser`
(FV decompression/extraction), `pefile`, Capstone
(aarch64 skipdata sweeps; adrp+add / adr / pointer xref
searches), `llvm-objdump`. No partition writes, no
flashing, no PoC execution, and no fuse/OTP interaction
at any point. Firmware binaries are not redistributed
in this repository.

## References

- <https://github.com/rabaimor/s24u-unlock>
- <https://github.com/keyarr/oems24-audit>
  (incl. SVE-2026-3546 triage notes)
- <https://github.com/plomens/fold6-toolsfv-unlock>
- <https://github.com/coppfe/SM7635-Qualcomm-Research>
  (`QcomBds` / toolsfv notes)
- Qualcomm CVE-2026-25302 record (cveawg.mitre.org);
  Samsung Mobile Security, SMR Nov-2026
  (SVE-2026-3546 / CVE-2026-21155)
