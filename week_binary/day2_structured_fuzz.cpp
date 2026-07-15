// Day 2: structured PVAC deserialize fuzz + wrap/plaintext edge harness (ASAN/UBSAN)
// Build from hfhe-v2-solver:
// clang++ -std=c++17 -O1 -g -fsanitize=address,undefined -mcpu=apple-m2 \
//   -I../pvac_hfhe_cpp/include week_binary/day2_structured_fuzz.cpp -o week_binary/day2_structured_fuzz
#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include "../public_artifacts/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <cstring>
#include <string>
#include <chrono>

using namespace pvac;

static std::vector<uint8_t> readf(const char* p) {
    std::ifstream i(p, std::ios::binary);
    i.seekg(0, std::ios::end);
    auto n = i.tellg();
    i.seekg(0);
    std::vector<uint8_t> d((size_t)n);
    if (!d.empty()) i.read((char*)d.data(), n);
    return d;
}

static uint64_t rnd() { return csprng_u64(); }

static void put_u64(std::vector<uint8_t>& v, size_t off, uint64_t x) {
    if (off + 8 > v.size()) return;
    for (int i = 0; i < 8; ++i) v[off + i] = (uint8_t)((x >> (8 * i)) & 0xFF);
}

static void put_u32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    if (off + 4 > v.size()) return;
    for (int i = 0; i < 4; ++i) v[off + i] = (uint8_t)((x >> (8 * i)) & 0xFF);
}

static Fp public_layer0(const PubKey& pk, const Cipher& c) {
    Fp acc = c.c0.empty() ? fp_from_u64(0) : c.c0[0];
    for (const auto& e : c.E) {
        if (e.layer_id != 0 || e.w.empty()) continue;
        Fp term = fp_mul(e.w[0], pk.powg_B[e.idx]);
        acc = sgn_val(e.ch) > 0 ? fp_add(acc, term) : fp_sub(acc, term);
    }
    return acc;
}

static bool base_public_nonzero(const PubKey& pk, const Cipher& c) {
    for (size_t i = 0; i < c.L.size(); ++i) {
        if (c.L[i].rule != RRule::BASE) continue;
        Fp acc = (i == 0 && !c.c0.empty()) ? c.c0[0] : fp_from_u64(0);
        for (const auto& e : c.E) {
            if (e.layer_id != (uint32_t)i || e.w.empty()) continue;
            Fp term = fp_mul(e.w[0], pk.powg_B[e.idx]);
            acc = sgn_val(e.ch) > 0 ? fp_add(acc, term) : fp_sub(acc, term);
        }
        if (acc.lo == 0 && acc.hi == 0) return false;
    }
    return true;
}

int main() {
    std::cout << "=== Day2 structured fuzz + edge harness ===\n";
    auto ctb = readf("public_artifacts/secret.ct");
    size_t pos = 16;
    auto take_u64 = [&]() {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= (uint64_t)ctb[pos++] << (8 * i);
        return v;
    };
    uint64_t count = take_u64();
    uint64_t n0 = take_u64();
    if (n0 == 0 || pos + n0 > ctb.size()) {
        std::cerr << "bad first cipher\n";
        return 1;
    }
    std::vector<uint8_t> base(ctb.begin() + pos, ctb.begin() + pos + n0);
    std::cout << "challenge_cts=" << count << " first_cipher_len=" << base.size() << "\n";

    // ---- A. Structured mutations on wire header-ish regions ----
    int ok = 0, rej = 0;
    const int N = 10000;
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < N; ++i) {
        auto mut = base;
        int mode = (int)(rnd() % 8);
        switch (mode) {
        case 0: // corrupt magic/version/tag
            if (mut.size() > 6) {
                mut[rnd() % 6] ^= (uint8_t)(1 + (rnd() & 0x3f));
            }
            break;
        case 1: // overwrite slots u64 (offset 6)
            put_u64(mut, 6, rnd());
            break;
        case 2: // overwrite nL u64
            put_u64(mut, 14, rnd() % 16); // small-ish or random
            if (rnd() & 1) put_u64(mut, 14, (uint64_t)1 << (rnd() % 40));
            break;
        case 3: // random rule byte near layer start
            if (mut.size() > 30) mut[22 + (rnd() % 8)] = (uint8_t)(rnd() & 0xFF);
            break;
        case 4: // huge nPC-like fields in early body
            if (mut.size() > 80) put_u64(mut, 40 + (rnd() % 32), (uint64_t)-1);
            break;
        case 5: // truncate to random prefix
            mut.resize(1 + (rnd() % mut.size()));
            break;
        case 6: // extend with random
            for (int k = 0; k < 1 + (int)(rnd() % 128); ++k) mut.push_back((uint8_t)rnd());
            break;
        default: // multi-site scramble
            for (int t = 0; t < 16; ++t) mut[rnd() % mut.size()] = (uint8_t)rnd();
            break;
        }
        try {
            auto c = pvac_ser::deserialize_cipher(mut.data(), mut.size());
            (void)c;
            ok++;
        } catch (...) {
            rej++;
        }
    }
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0)
                  .count();
    std::cout << "structured_deser_fuzz N=" << N << " accept=" << ok << " reject=" << rej
              << " ms=" << ms << "\n";

    // ---- B. Known-sk edge plaintexts / wrap boundaries ----
    Params prm;
    prm.noise_entropy_bits = 128;
    PubKey pk;
    SecKey sk;
    keygen(prm, pk, sk);

    int edge_fail = 0;
    auto check_text = [&](const std::string& msg, const char* tag) {
        auto cts = enc_text(pk, sk, msg);
        auto back = dec_text(pk, sk, cts);
        if (back != msg) {
            std::cerr << "FAIL roundtrip " << tag << "\n";
            edge_fail++;
            return;
        }
        // every data block should be wrapped (2 BASE)
        for (size_t i = 1; i < cts.size(); ++i) {
            int bases = 0;
            for (auto& L : cts[i].L)
                if (L.rule == RRule::BASE) bases++;
            if (bases != 2) {
                std::cerr << "FAIL wrap bases=" << bases << " " << tag << "\n";
                edge_fail++;
            }
            if (!base_public_nonzero(pk, cts[i])) {
                std::cerr << "FAIL wrapped public zero leak " << tag << "\n";
                edge_fail++;
            }
            // public serdes
            auto blob = pvac_ser::serialize_cipher(cts[i]);
            auto d = pvac_ser::deserialize_cipher(blob.data(), blob.size());
            if (d.L.size() != cts[i].L.size()) {
                std::cerr << "FAIL serdes " << tag << "\n";
                edge_fail++;
            }
        }
    };

    // empty / zeros / ones / small HW / max-ish text blocks
    check_text("", "empty");
    check_text(std::string(1, '\0'), "one_null");
    check_text(std::string(15, '\0'), "15_null");
    check_text(std::string(45, '\0'), "45_null");
    check_text(std::string(15, '\x01'), "15_ones");
    check_text(std::string(15, '\xFF'), "15_ff");
    check_text("A", "one_char");
    check_text(std::string(14, 'A') + "B", "15_boundary");
    check_text(std::string(16, 'x'), "16_cross_block");
    check_text(std::string(315, 'Z'), "maxish_315"); // 21*15
    // low hamming weight patterns
    {
        std::string s(30, '\0');
        s[0] = 1;
        s[29] = 2;
        check_text(s, "low_hw");
    }
    // repeated encrypt same plaintext: PC/seeds should differ
    {
        auto a = enc_text(pk, sk, std::string(15, 'Q'));
        auto b = enc_text(pk, sk, std::string(15, 'Q'));
        bool same_pc = false;
        if (a.size() > 1 && b.size() > 1 && !a[1].L.empty() && !b[1].L.empty() &&
            !a[1].L[0].PC.empty() && !b[1].L[0].PC.empty()) {
            same_pc = std::equal(a[1].L[0].PC[0].begin(), a[1].L[0].PC[0].end(),
                                 b[1].L[0].PC[0].begin());
        }
        if (same_pc) {
            std::cerr << "FAIL identical PC across independent wraps\n";
            edge_fail++;
        } else {
            std::cout << "ok independent wrap PC uniqueness\n";
        }
    }

    // raw vs wrap zero public behavior (document only)
    Cipher raw0 = enc_fp_raw_depth(pk, sk, fp_from_u64(0), 2);
    Cipher wrap0 = enc_fp_wrapped_depth(pk, sk, fp_from_u64(0), 2);
    bool raw_zero = (public_layer0(pk, raw0).lo == 0 && public_layer0(pk, raw0).hi == 0);
    bool wrap_safe = base_public_nonzero(pk, wrap0);
    std::cout << "raw_zero_public_zero=" << raw_zero << " wrap_zero_safe=" << wrap_safe << "\n";
    if (!wrap_safe) edge_fail++;

    // depth extremes for wrap
    for (int d : {0, 1, 2, 8, 32}) {
        Cipher w = enc_fp_wrapped_depth(pk, sk, fp_from_u64(42), d);
        Fp dec = dec_value(pk, sk, w);
        if (dec.lo != 42 || dec.hi != 0) {
            std::cerr << "FAIL depth dec d=" << d << "\n";
            edge_fail++;
        }
        if (!base_public_nonzero(pk, w)) {
            std::cerr << "FAIL depth wrap zero leak d=" << d << "\n";
            edge_fail++;
        }
    }
    std::cout << "edge_fail=" << edge_fail << "\n";
    if (edge_fail) {
        std::cout << "DAY2 FAIL\n";
        return 2;
    }
    std::cout << "DAY2 PASS (no sanitizer abort, edge harness clean)\n";
    return 0;
}
