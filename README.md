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
