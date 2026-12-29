# We tried to unlock my Galaxy M55s. Here's every dead end we hit.

So here's the deal. I have a Galaxy M55s (`SM-M558B`, Snapdragon
7 Gen 1 / SM7450), currently on `M558BXXS3DZH1` — binary 3,
One UI 8.5, August 2026 patch. Samsung took the "OEM
unlocking" toggle away in One UI 8, and binary 3 means I
can't just Odin-downgrade to an older firmware either. Dead
end on the normal path.

But I already had temp root on the phone (KernelSU), which
meant we could actually look inside the thing with `su` and
ask: is there any other way in?

## First try: the famous `toolsfv` trick — and the partition just wasn't there

You've probably seen the S24 Ultra unlock going around
(rabaimor's `s24u-unlock`, then the Fold 6 port). The idea
is beautiful: Qualcomm's boot code reads a little debug
partition called `toolsfv` before the real bootloader, and
checks its shape but never its signature (CVE-2026-25302).
So you stuff an older, still-unlockable Samsung bootloader
in there, and the phone happily runs it. M55s is also
Samsung + Qualcomm, so our first thought was: surely this
works here too, right?

Wrong. We went in with `su`, listed
`/dev/block/by-name/` expecting to find `toolsfv` sitting
next to the other firmware partitions like it does on the
S24... and it just wasn't there. What *was* there was
`imagefv`, which confused us for a second — no wait, that's
a different partition (the display/splash firmware volume),
and it's red herring here. We then enumerated every UFS
LUN in sysfs and parsed the `sde` GPT by hand (4 KiB blocks,
39 of 44 entries used, no gaps, a big 320 MiB `pad` at the
end). No `toolsfv`, no `catefv`, no `testparti`. Nowhere.
The partition the whole trick writes into simply doesn't
exist on this phone.

Okay, we thought, maybe we carve one out of `pad`? There's
free GPT entries and the space is right there. But then we
asked the more basic question: does this phone's boot code
even *read* `toolsfv`? So we decompressed the `uefi`
firmware volume (guided section `1d301fe9-…`), extracted
`QcomBds`, and searched the plaintext code for the famous
loader. Nothing. `toolsfv` shows up exactly once as a
*name* in a memory-region accounting table (`tools.fv` /
`FV Region`, `toolsfv` / `TestFV Region`, `ABOOT FV`) —
labelling for the FW-region CRC tracker. A Capstone xref
scan found no code referencing that string at all, and
`QuestLoadDebugToolsFv` / `MountDesiredFVFromPartition`
occur zero times in the whole ~70 MB decompressed corpus
of `uefi` + `abl` + `imagefv`.

That stung a bit, but it did explain the last check: we
pulled Qualcomm's CVE-2026-25302 record (286 affected
products) and searched it for our chip. SM7450 isn't there.
SM7325P is — different chip, Snapdragon 778G+, easy to
confuse. Once we saw that, it all made sense: this
platform's retail BSP apparently never shipped the
vulnerable loader, and Samsung never provisioned the
partition. Two independent reasons the trick fails, either
one of which would have been enough.

We were bummed, but at least we knew *why*. And knowing why
pointed us at the next idea: Samsung's own bootloader bug
from November 2026, SVE-2026-3546 / CVE-2026-21155.

## Second try: Samsung's own bootloader CVE — alive for about ten minutes

This one got us properly excited for a bit. Samsung's SVE
describes an out-of-bounds write in the bootloader,
reachable by a physical attacker, patched in the November
2026 security release. Our phone is on the August 2026
patch — squarely in the pre-fix window. And unlike the
`toolsfv` thing, there was a public proof-of-concept
floating around (Gabriel2392's SVE-2026-3546 repo).

Then we actually read the PoC. It's Exynos-only (S5E8825
Little Kernel), it derives every address from that one
chip's memory map, and the payload literally fuses OTP
KEY2 state via SMC as its demo. Do not run that on a
Qualcomm phone. Keyarr had already done the homework for
the S24 (SM8650) and concluded the Qualcomm ABL Odin
handler doesn't have the decompression sink the PoC
needs.

Still, our ABL is the same `Sec_Auth_Odin.c` family, and
"probably the same dead end" isn't the same as proven —
so we checked our own phone's handler properly. We
extracted the `Odin` PE (962,560 bytes) from the ABL inner
FV and swept all 172,032 instructions. The controls
passed (`LOKE` and `Xmit Completed` have real code xrefs),
and then everything else matched the S24 result eerily
well: the dispatcher at `0x57c8` uses the exact same
`0x21/0x44/0x88` bitmask — subs 2 and 6 both funnel into
the plain raw receiver, 3 and 7 into the same finalizer —
and the decompression strings (`mdcompress`,
`Uncompressed BlkSize…`, `zlib compression`) sit in the
binary with zero references, like decoration. The data
path is bounded six ways (state must be 0 or 5, size <
`0x6400001`, chunk bit-31 reject, offset clamp at
100 MiB), and in the flash routine the sparse writer is
only reachable when SecAuth returns 0 *and* EnhanceCheck
returns 0. `AUTH_LATER` (ret 4) looked like a possible
shortcut for a second, but it just sets a defer flag,
prints, and loops back to re-extract and re-verify. It
never falls through to writing.

So that was dead end number two — but this time with
M55s-specific evidence instead of just "the S24 guy said
so". Small comfort, but honest comfort.

## Third thing: poking the parsers ourselves, hunting a bug of our own

While we were in there, we poked at the two parsers a USB
attacker actually feeds: the PIT reader and the sparse
image writer.

The sparse writer (`0x3038`, helper `0x2620`) turned out
to be checked everywhere we looked — checked-add on the
image offset, bogus-size checks for CRC/FILL chunks,
chunk-vs-partition size checks. The strings that sound
scariest (`Write/Dload Buffer overflow!`) are orphans
with no code referencing them.

The PIT receive path (`0x65/2`) gave us one genuine
almost-moment: it computes `index * 500` in 32-bit and
validates the result against the 0x8000-byte PIT buffer.
A huge index wraps the product small and passes the
check, right? For about thirty seconds we thought we had
it. Then we traced the accept path and watched it build
the destination pointer from that *same* wrapped 32-bit
product (`base + zext(product)`). Consistent truncation —
the check and the pointer agree, so there's no OOB write.
We nearly wrote up a fake vulnerability. Glad we read
the code first.

What's still on the table: LinuxLoader's fastboot/BOTA
parsers (we only inventoried their strings), the deeper
finalize-worker internals, diffing our ABL against a
post-November-2026 build to see where Samsung's patch
actually landed, and the `apdp` debug-policy partition,
which is an encrypted blob we can't read from strings
alone. Those are the next rocks to turn over.

## The honest bottom line

For this phone, on binary 3, we're stuck — and now we
know exactly why, twice over. It's not the silicon's
fault: an M55s still on binary 1/2 unlocks the boring
normal way (the toggle exists on One UI 6.1/7), and other
manufacturers' SM7450 devices fastboot just fine. Samsung
removing the toggle in One UI 8 and then baking binary 3
into the hardware rollback counter is what closes the
door. Temp root is still ours while the phone stays
awake — live mods, debloat, all that — but verified boot
stays enforcing, so no persistent custom recovery or
kernel. And the warranty bit on this unit already reads
1, so Samsung Pay and Secure Folder were gone before we
started digging.

We'll keep believing something wonderful is about to
happen, but we'll keep checking the accept path before
we celebrate.

## How we did this (and what we definitely didn't do)

Everything here is read-only dumps (`dd` reads with `su`)
plus offline static analysis: `uefi-firmware-parser` for
FV decompression, `pefile`, Capstone for xref sweeps,
`llvm-objdump`. No partition writes, no flashing, no PoC
execution, no fuse or OTP anything, at any point. The
firmware dumps themselves aren't in this repo — just our
notes.

Standing on the shoulders of: rabaimor (`s24u-unlock`),
keyarr (`oems24-audit`, including the SVE-2026-3546
triage), plomens (Fold 6 `toolsfv` port), and the SM7635
Qualcomm research notes.
