"""Offline check of the keystream model: decrypt a trusted token's guarded record.

Sections 112/114/115 pinned the emitter: the guarded records are XORed with a
per-8-byte-block keystream; block 0's mixing words are zero (the field entry's
own slots are empty at that point - measured), so block 0's keystream is
Nj(16, [0,0,seed[1],seed[2]], 8, 0, 0) - pure seed. This script:

1. implements Nj + wL in Python (wL pinned empirically: (word>>>byte*8)&255);
2. takes a trusted captured token (probe_head's head.json), finds the tag-132
   record (the mining transcript, ~850-950 B - the only large record);
3. XORs its first bytes with the seed-derived keystream and prints the
   plaintext - if the model is right, the transcript's known markers
   (CSSMathMin, GMT+0900, Linux x86_64 - section 96) appear in the clear.

    python3 research/keystream_check.py --token-json /tmp/bg-head/head.json
"""
import argparse
import base64
import json
import sys

MASK = 0xFFFFFFFF


def i32(x):
    x &= MASK
    return x - (1 << 32) if x & 0x80000000 else x


def rot_r(x, n):
    x &= MASK
    return ((x >> n) | (x << (32 - n))) & MASK


def rot_l(x, n):
    x &= MASK
    return ((x << n) | (x >> (32 - n))) & MASK


def wL(word, byte_index):
    return (word >> (byte_index * 8)) & 255


def nj(y, F, z, p, O):
    """The keystream generator, verbatim from the emitter's eval (section 112)."""
    D = F[2] & 0xFFFFFFFF
    u = F[3] & 0xFFFFFFFF
    p &= MASK
    O &= MASK
    for E in range(y):
        O = rot_r(O, z)
        O = (O + p) & MASK
        p = rot_l(p, 3)
        O = (O ^ ((D + 1742) & MASK)) & MASK
        u = rot_r(u, z)
        p = (p ^ O) & MASK
        u = (u + D) & MASK
        D = rot_l(D, 3)
        u = (u ^ ((E + 1742) & MASK)) & MASK
        D = (D ^ u) & MASK
    return [wL(p, 3), wL(p, 2), wL(p, 1), wL(p, 0),
            wL(O, 3), wL(O, 2), wL(O, 1), wL(O, 0)]


def parse_token(tok):
    raw = base64.urlsafe_b64decode(tok[1:] + "=" * (-len(tok[1:]) % 4))
    return raw


def records(raw):
    """Find the tagged records anywhere in the body: [tag][len16][payload].

    The head region is longer than 3 bytes on this build (the constant group is
    head output - section 111), so records do not start at body[0]; scan for the
    protocol tags instead of parsing linearly."""
    body = raw[5:]
    out = []
    for i in range(len(body) - 3):
        tag = body[i]
        if tag in (18, 23, 98, 99, 117, 132):
            ln = int.from_bytes(body[i + 1:i + 3], "big")
            if 0 < ln <= len(body) - i - 3:
                out.append((tag, body[i + 3:i + 3 + ln], i))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--token-json", default="/tmp/bg-head/head.json")
    ap.add_argument("--seed", default="0,-564503837,-455607492",
                    help="comma-separated seed words (section 114)")
    a = ap.parse_args()

    d = json.load(open(a.token_json))
    tok = d["token"]
    raw = parse_token(tok)
    print("token %d chars / %d B" % (len(tok), len(raw)))
    seed = [int(x) & 0xFFFFFFFF for x in a.seed.split(",")]
    print("seed", seed)
    ks = nj(16, [0, 0, seed[1], seed[2]], 8, 0, 0)
    print("keystream block 0:", ks)

    for tag, payload, off in records(raw):
        print("record tag=%s len=%d at body offset %d" % (tag, len(payload), off))
        if tag == 132 and len(payload) > 100:
            pt = bytes(b ^ k for b, k in zip(payload[:64], (ks * 8)[:64]))
            print("tag-132 plaintext head:", pt[:64])
            markers = (b"CSSMathMin", b"GMT+0900", b"Linux x86_64")
            for m in markers:
                print("  marker %-12s in plaintext: %s" % (m.decode(), m in pt))
            # later blocks use chained mixing words; only block 0 is seed-only
            print("  (blocks 1+ are chained - section 112)")


if __name__ == "__main__":
    main()
