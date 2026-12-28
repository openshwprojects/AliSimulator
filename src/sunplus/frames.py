"""
The frame buffers of pictures and video, groups 36 and 37: a table of addresses in units of 1 KB,
the luma of each buffer from (36, 0) on, then the chroma (Cb and Cr by turns, one line for two of
luma) in the same order in group 37, after unused entries (0x100000) and others with bit 19 set (on
the Startrack; what they are is not known).  (81, 17) is how many bytes a line has.
"""
from sunplus import grp, read32

LUMA, CHROMA, PITCH = grp(36, 0), grp(37, 0), grp(81, 17)
NOT_THESE = 0x180000


def buffer(sim, n):
    """(luma, chroma, bytes a line) of buffer n, physical addresses."""
    chroma = [at for at in (read32(sim, CHROMA + 4 * i) for i in range(32)) if at and not at & NOT_THESE]
    return read32(sim, LUMA + 4 * n) << 10, chroma[n] << 10, pitch(sim)


def pitch(sim):
    return read32(sim, PITCH) & 0xFFFF
