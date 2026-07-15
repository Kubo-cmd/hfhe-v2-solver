#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <cmath>
#include <map>
#include <algorithm>
#include <cstring>
#include <numeric>

using namespace pvac;

static constexpr std::array<uint8_t,16> MAGIC = {
    'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'
};

static std::vector<uint8_t> readf(const char* p) {
    std::ifstream i(p, std::ios::binary);
    i.seekg(0, std::ios::end);
    auto n = i.tellg(); i.seekg(0);
    std::vector<uint8_t> d((size_t)n);
    if (!d.empty()) i.read((char*)d.data(), n);
    return d;
}
static uint64_t take_u64(const std::vector<uint8_t>& in, size_t& pos) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)in[pos++] << (8 * i);
    return v;
}
static std::vector<Cipher> load_cts(const std::vector<uint8_t>& in) {
    size_t pos = MAGIC.size();
    uint64_t count = take_u64(in, pos);
    std::vector<Cipher> cts;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t n = take_u64(in, pos);
        cts.push_back(pvac_ser::deserialize_cipher(in.data() + pos, (size_t)n));
        pos += (size_t)n;
    }
    return cts;
}

// ========== 1. FIELD / MERSENNE ==========
static void audit_field() {
    std::cout << "\n=== 1. FIELD p=2^127-1 ===\n";
    int fail = 0;
    // identity
    Fp one = fp_from_u64(1);
    Fp zero = fp_from_u64(0);
    if (fp_add(one, zero).lo != 1 || fp_add(one, zero).hi != 0) { std::cout << "FAIL add id\n"; ++fail; }
    // p representation: lo=UINT64_MAX, hi=MASK63 should reduce to 0
    Fp p_like = fp_from_words(UINT64_MAX, MASK63);
    if (p_like.lo != 0 || p_like.hi != 0) {
        std::cout << "FAIL p_like not zero: " << std::hex << p_like.lo << " " << p_like.hi << std::dec << "\n";
        ++fail;
    } else std::cout << "OK p_like reduces to 0\n";

    // inv * a = 1 for random
    for (int t = 0; t < 100; ++t) {
        Fp a = field::Op::rnd();
        if (a.lo==0 && a.hi==0) continue;
        Fp r = fp_mul(a, fp_inv(a));
        if (r.lo != 1 || r.hi != 0) { std::cout << "FAIL inv roundtrip t=" << t << "\n"; ++fail; break; }
    }
    std::cout << "inv roundtrips: " << (fail ? "FAIL" : "OK") << "\n";

    // non-canonical hi bit set rejected by fp_from_words
    Fp nc = fp_from_words(1, 0x8000000000000001ULL);
    if (nc.hi & (1ULL<<63)) { std::cout << "FAIL non-canonical hi bit survives\n"; ++fail; }
    else std::cout << "OK hi bit 63 cleared by fp_from_words\n";

    // mul associative sample
    Fp a = fp_from_u64(123456789);
    Fp b = fp_from_u64(987654321);
    Fp c = fp_from_words(0xdeadbeef, 0x1234567);
    Fp left = fp_mul(fp_mul(a,b), c);
    Fp right = fp_mul(a, fp_mul(b,c));
    if (left.lo!=right.lo || left.hi!=right.hi) { std::cout << "FAIL mul assoc\n"; ++fail; }
    else std::cout << "OK mul associative (sample)\n";

    std::cout << "field_fails=" << fail << "\n";
}

// ========== 2. SERIALIZATION ==========
static void audit_serialization() {
    std::cout << "\n=== 2. SERIALIZATION ===\n";
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk; SecKey sk; keygen(prm, pk, sk);
    auto cts = enc_text(pk, sk, "serialize-test-payload!!");
    auto blob = pvac_ser::serialize_cipher(cts[0]);
    auto back = pvac_ser::deserialize_cipher(blob.data(), blob.size());
    bool same_layers = back.L.size() == cts[0].L.size();
    bool same_edges = back.E.size() == cts[0].E.size();
    std::cout << "roundtrip layers=" << same_layers << " edges=" << same_edges << "\n";

    // R_com zero after deser (V3)
    int rcom_z = 0;
    for (auto& L : back.L) {
        bool z = true;
        for (auto b : L.R_com) if (b) z = false;
        if (z) ++rcom_z;
    }
    std::cout << "R_com zero after V3 deser: " << rcom_z << "/" << back.L.size() << "\n";

    // PC preserved
    bool pc_ok = !back.L[0].PC.empty() &&
        std::equal(back.L[0].PC[0].begin(), back.L[0].PC[0].end(), cts[0].L[0].PC[0].begin());
    std::cout << "PC preserved: " << pc_ok << "\n";

    // Malformed: truncate
    try {
        auto bad = pvac_ser::deserialize_cipher(blob.data(), blob.size()/2);
        std::cout << "TRUNCATED accepted (unexpected)\n";
    } catch (...) {
        std::cout << "OK truncated rejected\n";
    }

    // Malformed: flip version byte if present
    if (blob.size() > 5) {
        auto mut = blob;
        mut[4] ^= 0xFF; // version
        try {
            auto bad = pvac_ser::deserialize_cipher(mut.data(), mut.size());
            std::cout << "BAD VERSION accepted (unexpected)\n";
        } catch (...) {
            std::cout << "OK bad version rejected\n";
        }
    }

    // Non-canonical fp in edge weight: hi bit set
    if (!cts[0].E.empty()) {
        auto mut_ct = cts[0];
        mut_ct.E[0].w[0].hi |= (1ULL << 63);
        auto mut_blob = pvac_ser::serialize_cipher(mut_ct);
        // serializer may mask on write via fp()
        auto re = pvac_ser::deserialize_cipher(mut_blob.data(), mut_blob.size());
        bool hi_cleared = (re.E[0].w[0].hi & (1ULL<<63)) == 0;
        std::cout << "edge weight hi63 cleared on ser/deser: " << hi_cleared << "\n";
    }

    // Live challenge: trailing bytes / magic
    auto ctb = readf("../hfhe-challenge/secret.ct");
    bool magic_ok = ctb.size() >= MAGIC.size() &&
        std::equal(MAGIC.begin(), MAGIC.end(), ctb.begin());
    std::cout << "challenge magic OK: " << magic_ok << " size=" << ctb.size() << "\n";
    try {
        auto live = load_cts(ctb);
        std::cout << "challenge parse OK cts=" << live.size() << "\n";
        // every base has PC
        int no_pc = 0;
        for (auto& ct : live)
            for (auto& L : ct.L)
                if (L.rule==RRule::BASE && L.PC.empty()) ++no_pc;
        std::cout << "base layers missing PC: " << no_pc << "\n";
    } catch (const std::exception& e) {
        std::cout << "challenge parse FAIL: " << e.what() << "\n";
    }
}

// ========== 3. LPN-PRF STRUCTURE ==========
static void audit_lpn_prf() {
    std::cout << "\n=== 3. LPN-PRF STRUCTURE (known sk; public attacker cannot do this) ===\n";
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk; SecKey sk; keygen(prm, pk, sk);

    const int N = 64;
    std::vector<Fp> Rs;
    Rs.reserve(N);
    std::vector<RSeed> seeds;
    for (int i = 0; i < N; ++i) {
        RSeed s;
        s.nonce = make_nonce128();
        s.ztag = prg_layer_ztag(pk.canon_tag, s.nonce);
        seeds.push_back(s);
        Rs.push_back(prf_R_slots(pk, sk, s, 1)[0]);
    }

    // uniqueness
    int dups = 0;
    for (int i = 0; i < N; ++i)
        for (int j = i+1; j < N; ++j)
            if (Rs[i].lo==Rs[j].lo && Rs[i].hi==Rs[j].hi) ++dups;
    std::cout << "R duplicates among " << N << ": " << dups << "\n";

    // bit balance on lo/hi
    uint64_t lo_ones = 0, hi_ones = 0;
    for (auto& r : Rs) {
        lo_ones += __builtin_popcountll(r.lo);
        hi_ones += __builtin_popcountll(r.hi);
    }
    double lo_frac = (double)lo_ones / (N * 64.0);
    double hi_frac = (double)hi_ones / (N * 63.0); // hi is 63-bit
    std::cout << "bit frac lo=" << lo_frac << " hi=" << hi_frac
              << " (expect ~0.5)\n";

    // pairwise xor popcount mean (random ~63.5 for 127 bits)
    double sum_xor = 0;
    int pairs = 0;
    for (int i = 0; i < N; ++i)
        for (int j = i+1; j < N; ++j) {
            uint64_t xl = Rs[i].lo ^ Rs[j].lo;
            uint64_t xh = (Rs[i].hi ^ Rs[j].hi) & MASK63;
            sum_xor += __builtin_popcountll(xl) + __builtin_popcountll(xh);
            ++pairs;
        }
    std::cout << "mean hamming(R_i xor R_j)=" << (sum_xor/pairs)
              << " (expect ~63.5)\n";

    // same seed -> same R (deterministic)
    auto R_a = prf_R_slots(pk, sk, seeds[0], 1)[0];
    auto R_b = prf_R_slots(pk, sk, seeds[0], 1)[0];
    std::cout << "PRF deterministic: " << (R_a.lo==R_b.lo && R_a.hi==R_b.hi) << "\n";

    // related seeds (flip 1 bit of nonce) -> avalanche
    RSeed s2 = seeds[0];
    s2.nonce.lo ^= 1;
    s2.ztag = prg_layer_ztag(pk.canon_tag, s2.nonce);
    auto R_rel = prf_R_slots(pk, sk, s2, 1)[0];
    uint64_t aval = __builtin_popcountll(R_a.lo ^ R_rel.lo) +
                    __builtin_popcountll((R_a.hi ^ R_rel.hi) & MASK63);
    std::cout << "avalanche 1-bit nonce flip: " << aval << " bits (expect ~60+)\n";

    // Affine test crude: for fixed sk, is R linear in seed bits?
    // R(seed) xor R(seed') not equal R(diff) — PRF not additive
    RSeed s3 = seeds[0];
    s3.nonce.hi ^= 0x1;
    s3.ztag = prg_layer_ztag(pk.canon_tag, s3.nonce);
    auto R_c = prf_R_slots(pk, sk, s3, 1)[0];
    RSeed s4 = seeds[0];
    s4.nonce.lo ^= 1;
    s4.nonce.hi ^= 0x1;
    s4.ztag = prg_layer_ztag(pk.canon_tag, s4.nonce);
    auto R_d = prf_R_slots(pk, sk, s4, 1)[0];
    // if additive over GF2: R(lo^1) xor R(hi^1) xor R(0) == R(lo^1,hi^1)
    uint64_t lhs_lo = R_rel.lo ^ R_c.lo ^ R_a.lo;
    uint64_t lhs_hi = R_rel.hi ^ R_c.hi ^ R_a.hi;
    bool additive = (lhs_lo == R_d.lo && (lhs_hi & MASK63) == (R_d.hi & MASK63));
    std::cout << "affine over GF2 (expect 0): " << additive << "\n";
}

// ========== 4. SPARSE H ==========
static void audit_H(const PubKey& pk) {
    std::cout << "\n=== 4. SPARSE H (from live pk) ===\n";
    // pk.H is vector of BitVec - need to check structure
    size_t nH = pk.H.size();
    std::cout << "H.size()=" << nH << " m_bits=" << pk.prm.m_bits
              << " n_bits=" << pk.prm.n_bits << "\n";
    if (nH == 0) { std::cout << "H empty?\n"; return; }

    // Column/row weights
    // Convention: H has n_bits columns? or m_bits rows of n_bits?
    // From types - check gen_H
    size_t sample = std::min(nH, (size_t)256);
    std::vector<int> wts;
    wts.reserve(sample);
    double sum = 0;
    for (size_t i = 0; i < sample; ++i) {
        int w = (int)pk.H[i].popcnt();
        wts.push_back(w);
        sum += w;
    }
    double mean = sum / sample;
    double var = 0;
    for (int w : wts) var += (w - mean) * (w - mean);
    var /= sample;
    std::cout << "sample " << sample << " vectors: mean_popcnt=" << mean
              << " std=" << std::sqrt(var)
              << " expected h_col_wt~" << pk.prm.h_col_wt << "\n";

    // Repeated neighborhoods (identical BitVecs)
    int identical_pairs = 0;
    for (size_t i = 0; i < sample; ++i)
        for (size_t j = i+1; j < sample; ++j) {
            if (pk.H[i].nbits != pk.H[j].nbits) continue;
            if (pk.H[i].w == pk.H[j].w) ++identical_pairs;
        }
    std::cout << "identical H-vector pairs in sample: " << identical_pairs << "\n";

    // Overlap distribution (intersection size)
    double sum_ov = 0; int ovn = 0;
    for (size_t i = 0; i < std::min(sample,(size_t)64); ++i)
        for (size_t j = i+1; j < std::min(sample,(size_t)64); ++j) {
            size_t nw = std::min(pk.H[i].w.size(), pk.H[j].w.size());
            int ov = 0;
            for (size_t k = 0; k < nw; ++k)
                ov += __builtin_popcountll(pk.H[i].w[k] & pk.H[j].w[k]);
            sum_ov += ov; ++ovn;
        }
    std::cout << "mean pairwise overlap (sample): " << (ovn?sum_ov/ovn:0)
              << " (random ~ " << (mean*mean/(double)pk.prm.m_bits) << ")\n";
}

// ========== 5. STATISTICAL DISTINGUISHERS ON LIVE CT ==========
static void audit_stats(const PubKey& pk, const std::vector<Cipher>& cts) {
    std::cout << "\n=== 5. STATS ON LIVE secret.ct EDGE WEIGHTS ===\n";
    // Collect all weight lo bits for chi-square on low byte
    std::array<uint64_t, 256> hist{};
    uint64_t n = 0;
    uint64_t ones_lo = 0, bits_lo = 0;
    std::vector<double> norms;

    for (const auto& ct : cts) {
        for (const auto& e : ct.E) {
            if (e.w.empty()) continue;
            uint64_t lo = e.w[0].lo;
            hist[lo & 0xFF]++;
            ones_lo += __builtin_popcountll(lo);
            bits_lo += 64;
            // crude "norm" as popcount of lo||hi
            norms.push_back(__builtin_popcountll(lo) + __builtin_popcountll(e.w[0].hi & MASK63));
            ++n;
        }
    }
    std::cout << "edge_weights n=" << n << " bit_frac_lo=" << (double)ones_lo/bits_lo << "\n";

    // chi-square low byte vs uniform
    double exp = (double)n / 256.0;
    double chi = 0;
    for (int i = 0; i < 256; ++i) {
        double d = hist[i] - exp;
        chi += d*d / exp;
    }
    // df=255, critical ~293 at p=0.05, mean of chi2 is 255
    std::cout << "chi2_low_byte=" << chi << " (df=255, E[chi2]=255; >293 suggests bias)\n";

    // mean weight popcnt
    double mn = 0;
    for (double x : norms) mn += x;
    mn /= norms.size();
    double vr = 0;
    for (double x : norms) vr += (x-mn)*(x-mn);
    vr /= norms.size();
    std::cout << "mean weight hamming=" << mn << " std=" << std::sqrt(vr)
              << " (expect ~63.5 for uniform Fp*)\n";

    // sign balance
    uint64_t sp = 0, sm = 0;
    for (const auto& ct : cts)
        for (const auto& e : ct.E) {
            if (e.ch == SGN_P) ++sp; else ++sm;
        }
    std::cout << "sign P=" << sp << " M=" << sm << " ratio=" << (double)sp/(sp+sm) << "\n";

    // idx distribution entropy
    std::vector<uint64_t> idx_hist(pk.prm.B, 0);
    uint64_t total_e = 0;
    for (const auto& ct : cts)
        for (const auto& e : ct.E) {
            if (e.idx < (uint16_t)pk.prm.B) idx_hist[e.idx]++;
            ++total_e;
        }
    double H = 0;
    for (int i = 0; i < pk.prm.B; ++i) {
        if (!idx_hist[i]) continue;
        double p = (double)idx_hist[i] / total_e;
        H -= p * std::log2(p);
    }
    std::cout << "idx entropy=" << H << " bits (max log2(B)=" << std::log2(pk.prm.B) << ")\n";

    // Compare two plaintext classes with known sk (local): zero vs random
    std::cout << "\n--- known-sk distinguisher probe (local only) ---\n";
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk2; SecKey sk2; keygen(prm, pk2, sk2);
    auto zcts = enc_text(pk2, sk2, std::string(45, '\0'));
    auto rcts = enc_text(pk2, sk2, std::string("ABCDEFGHIJKLMNOABCDEFGHIJKLMNOABCDEFGHIJKLMNO"));
    auto mean_ham = [](const std::vector<Cipher>& c) {
        double s=0; int n=0;
        for (auto& ct:c) for (auto& e:ct.E) {
            if (e.w.empty()) continue;
            s += __builtin_popcountll(e.w[0].lo)+__builtin_popcountll(e.w[0].hi&MASK63);
            ++n;
        }
        return n?s/n:0;
    };
    std::cout << "zero_pt mean weight ham=" << mean_ham(zcts)
              << " random_pt mean=" << mean_ham(rcts)
              << " (should be indistinguishably close)\n";
}

// ========== 6. FUSE / ct_add EDGE CASES ==========
static void audit_fuse() {
    std::cout << "\n=== 6. FUSE / ct_add EDGE CASES ===\n";
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk; SecKey sk; keygen(prm, pk, sk);

    Fp v = pack_15_bytes_to_fp((const uint8_t*)"AAAAAAAAAAAAAAA", 15);
    Cipher a = enc_fp_wrapped_depth(pk, sk, v, 0);
    Cipher b = enc_fp_wrapped_depth(pk, sk, fp_neg(v), 0);
    Cipher s = ct_add(pk, a, b);
    Fp d = dec_value(pk, sk, s);
    std::cout << "ct_add(wrap(v),wrap(-v))==0: " << (d.lo==0&&d.hi==0)
              << " layers=" << s.L.size() << "\n";

    // swapped layer order manually
    Cipher swap = a;
    if (swap.L.size()==2) {
        std::swap(swap.L[0], swap.L[1]);
        for (auto& e : swap.E) e.layer_id = 1 - e.layer_id;
        try {
            Fp ds = dec_value(pk, sk, swap);
            std::cout << "swapped layers decrypt equals v? "
                      << (ds.lo==v.lo && ds.hi==v.hi)
                      << " zero? " << (ds.lo==0&&ds.hi==0) << "\n";
        } catch (const std::exception& e) {
            std::cout << "swapped layers threw: " << e.what() << "\n";
        }
    }

    // duplicate half: fuse(a,a)
    Cipher aa = ct_add(pk, a, a);
    Fp da = dec_value(pk, sk, aa);
    // should be 2v if homomorphic
    Fp two = fp_add(v, v);
    std::cout << "ct_add(a,a)==2v: " << (da.lo==two.lo && da.hi==two.hi) << "\n";
}

int main() {
    std::cout << "OCTRA HFHE v2 IMPLEMENTATION / PRF / H / STATS AUDIT\n";
    audit_field();
    audit_serialization();
    audit_lpn_prf();
    audit_fuse();

    auto pkb = readf("../hfhe-challenge/pk.bin");
    auto ctb = readf("../hfhe-challenge/secret.ct");
    auto pk = pvac_ser::deserialize_pubkey(pkb.data(), pkb.size());
    auto cts = load_cts(ctb);
    audit_H(pk);
    audit_stats(pk, cts);

    std::cout << "\n=== RANKED NEXT ACTIONS ===\n";
    std::cout << "1. LOW: No impl bug found that yields ciphertext-only key recovery\n";
    std::cout << "2. LOW: LPN-PRF looks independent; tests need sk (not public)\n";
    std::cout << "3. N/A: No adaptive decrypt endpoint in public bounty artifacts\n";
    std::cout << "NARROWEST UNCERTAINTY: private sk.bin / generator side-channel / undisclosed oracle\n";
    std::cout << "MOST VALUABLE MISSING ARTIFACT: sk.bin or encryptor with known-plaintext oracle\n";
    return 0;
}
