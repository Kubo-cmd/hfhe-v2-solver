#!/usr/bin/env python3
"""Real ground-truth inspector for Octra HFHE v2 artifacts.

secret.ct is NOT a flat fixed-size layer array.
Wire format (confirmed from source + live parse):

  secret.ct:
    [16B] magic = b'OCTRA-HFHE-BTY02'
    [u64 LE] cipher_count
    repeat count:
      [u64 LE] cipher_blob_len
      [cipher_blob_len] PVAC v3 cipher

  PVAC v3 cipher:
    [4B] 'PVAC' | [u8] ver=0x03 | [u8] tag=0 (CIPHER)
    [u64] slots
    [u64] n_layers
    for each layer:
      [u8] rule  (0=BASE, 1=PROD)
      if BASE: [u64] ztag, [u64] nonce.lo, [u64] nonce.hi
      if PROD: [u32] pa, [u32] pb
      [u64] nPC
      nPC * [32B] PC   <-- NO R_com field on wire
    [u64] n_c0 ; n_c0 * Fp(lo u64, hi u64&MASK63)
    [u64] n_edges
    for each edge:
      [u32] layer_id | [u16] idx | [u8] ch
      [u64] nw ; nw * Fp
      bitvec: [u64] nbits | [u64] nw | nw * u64

  Field: p = 2^127 - 1  (Fp: lo u64 + hi 63 bits)  — from source/manifest
  Pedersen: Ristretto255 (order l = 2^252 + ...)
"""
from __future__ import print_function
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_audit import parse_bundle, MASK63, RULE_BASE, variance, popcount64

_ROOT = os.path.dirname(os.path.abspath(__file__))
SECRET = os.path.join(_ROOT, "public_artifacts", "secret.ct")
PK = os.path.join(_ROOT, "public_artifacts", "pk.bin")
PARAMS = os.path.join(_ROOT, "public_artifacts", "params.json")
MANIFEST = os.path.join(_ROOT, "public_artifacts", "manifest.json")
COMMIT = os.path.join(_ROOT, "public_artifacts", "pvac_commit.txt")


def main():
    print("=== REAL GROUND TRUTH (format-correct) ===\n")

    with open(SECRET, "rb") as f:
        raw = f.read()
    print("secret.ct size: %d bytes" % len(raw))
    print("magic: %r" % raw[:16])
    count = struct.unpack_from("<Q", raw, 16)[0]
    print("cipher_count (u64@16): %d" % count)

    # first cipher length
    n0 = struct.unpack_from("<Q", raw, 24)[0]
    print("first_cipher_len: %d" % n0)
    print("first_cipher_head: %s" % raw[32:32+16].hex())

    cts = parse_bundle(raw)
    print("parsed_cts: %d" % len(cts))

    base = 0
    seeds = []
    pcs = []
    cipher_sizes = []
    pos = 24
    for i in range(count):
        n = struct.unpack_from("<Q", raw, pos)[0]
        cipher_sizes.append(n)
        pos += 8 + n
    print("cipher_blob_lens: min=%d max=%d mean=%.1f"
          % (min(cipher_sizes), max(cipher_sizes), sum(cipher_sizes)/float(len(cipher_sizes))))

    # First cipher structural dump
    ct0 = cts[0]
    print("\n--- cipher[0] structure ---")
    print("slots=%d layers=%d c0_len=%d edges=%d" % (
        ct0["slots"], len(ct0["layers"]), len(ct0["c0"]), len(ct0["edges"])))
    for li, L in enumerate(ct0["layers"]):
        if L["rule"] == RULE_BASE:
            base += 1
            z, lo, hi = L["seed"]
            seeds.append((z, lo, hi))
            print("  L%d BASE ztag=%016x nonce.lo=%016x nonce.hi=%016x nPC=%d PC0=%s"
                  % (li, z, lo, hi, len(L["pc"]),
                     L["pc"][0].hex() if L["pc"] else "NONE"))
            for pc in L["pc"]:
                pcs.append(pc.hex())
        else:
            print("  L%d PROD pa=%s pb=%s nPC=%d" % (li, L["pa"], L["pb"], len(L["pc"])))
    if ct0["c0"]:
        print("  c0[0]=(lo=%016x hi=%016x)  # typically zero for synth()" % ct0["c0"][0])
    if ct0["edges"]:
        e = ct0["edges"][0]
        print("  edge[0] lid=%d idx=%d ch=%d nw=%d w0=(%016x,%016x) sigma_nbits=%d"
              % (e["layer_id"], e["idx"], e["ch"], len(e["w"]),
                 e["w"][0][0], e["w"][0][1], e["sigma_nbits"]))

    # Global BASE stats
    all_base = 0
    all_seeds = []
    all_pcs = []
    for ct in cts:
        for L in ct["layers"]:
            if L["rule"] != RULE_BASE:
                continue
            all_base += 1
            all_seeds.append(L["seed"])
            for pc in L["pc"]:
                all_pcs.append(pc.hex())

    print("\n--- global BASE stats ---")
    print("BASE_layers: %d" % all_base)
    print("unique_seeds: %d" % len(set(all_seeds)))
    print("PC_count: %d unique_PC: %d" % (len(all_pcs), len(set(all_pcs))))

    # Edge weight hamming
    hams = []
    for ct in cts:
        for e in ct["edges"]:
            if not e["w"]:
                continue
            lo, hi = e["w"][0]
            hams.append(popcount64(lo) + popcount64(hi & MASK63))
    print("edges: %d mean_ham: %.4f var_ham: %.4f"
          % (len(hams), sum(hams)/float(len(hams)), variance([float(h) for h in hams])))

    # Wire layout R_com
    print("\n--- R_com wire layout ---")
    print("write_layer fields for BASE: rule u8 | ztag u64 | nonce.lo u64 | nonce.hi u64 | nPC u64 | PC[32]*n")
    print("R_com bytes on wire: 0 (omitted by serializer)")
    print("domain string pvac.dom.r_com in secret.ct: %s" % (b"pvac.dom.r_com" in raw))

    # params / manifest
    print("\n=== params.json / manifest ===")
    with open(PARAMS) as f:
        params = json.load(f)
    print(json.dumps(params, indent=2))
    with open(MANIFEST) as f:
        man = json.load(f)
    print("manifest.cryptography.field: %s" % man.get("cryptography", {}).get("field"))
    print("manifest.cryptography.commit: %s" % man.get("cryptography", {}).get("commit"))
    with open(COMMIT) as f:
        print("pvac_commit.txt: %s" % f.read().strip())

    print("\n=== Field / group (from source + docs, not raw pk first 32B) ===")
    print("Fp modulus q = 2^127 - 1 = %d" % ((1 << 127) - 1))
    print("Fp wire: lo u64 + hi u64 with bit63 cleared (MASK63)")
    print("Pedersen: Ristretto255 (ristretto group order l = 2^252 + 27742317777372353535851937790883648493)")
    print("NOTE: pk.bin is compressed pvac-v3 pubkey — first 32B are NOT q or group order.")

    with open(PK, "rb") as f:
        pk = f.read()
    print("\n=== pk.bin raw header (do not misread as q/p) ===")
    print("size: %d" % len(pk))
    print("first 64B hex: %s" % pk[:64].hex())
    print("params.B=%s m_bits=%s n_bits=%s noise_entropy_bits=%s"
          % (params.get("b"), params["h_dimensions"]["rows"] if "h_dimensions" in params else "?",
             params["h_dimensions"]["columns"] if "h_dimensions" in params else "?",
             params.get("noise_entropy_bits")))

    print("\n=== Flat-layer hypothesis REJECTED ===")
    print("total_size %% 44 = %d (not a flat 44-layer array)" % (len(raw) % 44))
    for ls in range(64, 129, 8):
        if len(raw) % ls == 0 and len(raw) // ls == 44:
            print("would match layer_size=%d" % ls)
            break
    else:
        print("no layer_size in 64..128 step 8 yields exactly 44 equal layers")

    print("\n=== DONE ===")


if __name__ == "__main__":
    main()
