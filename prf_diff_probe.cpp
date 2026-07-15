// Day-1 differential / statistical probe for pvac LPN-PRF + field reduction.
// Build from hfhe-v2-solver:
//   clang++ -std=c++17 -O2 -mcpu=apple-m2 -I../pvac_hfhe_cpp/include prf_diff_probe.cpp -o prf_diff_probe
// Run:
//   ./prf_diff_probe
#include <pvac/pvac.hpp>
#include <iostream>
#include <vector>
#include <array>
#include <cmath>
#include <cstring>
#include <chrono>
#include <iomanip>

using namespace pvac;

static int popcnt_fp(const Fp& x) {
    return __builtin_popcountll(x.lo) + __builtin_popcountll(x.hi & MASK63);
}

static int hamming_fp(const Fp& a, const Fp& b) {
    return __builtin_popcountll(a.lo ^ b.lo)
         + __builtin_popcountll((a.hi ^ b.hi) & MASK63);
}

static double chi2_uniform_256(const std::array<uint64_t,256>& hist, uint64_t n) {
    double exp = (double)n / 256.0;
    double chi = 0;
    for (int i = 0; i < 256; ++i) {
        double d = (double)hist[i] - exp;
        chi += d * d / exp;
    }
    return chi;
}

// ---- Test 1: Mersenne fp_from_words / reduce bias ----
static void test_mersenne_bias(int N) {
    std::cout << "\n=== Mersenne reduction bias (N=" << N << ") ===\n";
    std::array<uint64_t, 127> ones{};
    std::array<uint64_t, 256> hist_lo{};
    for (int i = 0; i < N; ++i) {
        uint64_t lo = csprng_u64();
        uint64_t hi = csprng_u64(); // may set bit63
        Fp x = fp_from_words(lo, hi);
        for (int b = 0; b < 64; ++b) if ((x.lo >> b) & 1) ones[b]++;
        for (int b = 0; b < 63; ++b) if ((x.hi >> b) & 1) ones[64 + b]++;
        hist_lo[x.lo & 0xFF]++;
    }
    int flags = 0;
    for (int b = 0; b < 127; ++b) {
        double p = (double)ones[b] / N;
        if (std::fabs(p - 0.5) > 0.02) {
            std::cout << "  FLAG bit" << b << " p=" << p << "\n";
            ++flags;
        }
    }
    double chi = chi2_uniform_256(hist_lo, N);
    std::cout << "  bit_bias_flags(>2pp)=" << flags
              << " chi2_lo_byte=" << chi
              << " (df=255, E≈255; >320 rough flag)\n";
    // Special: values near p boundary
    Fp p_like = fp_from_words(UINT64_MAX, MASK63);
    std::cout << "  p_like reduces_to_zero=" << (p_like.lo==0 && p_like.hi==0) << "\n";
}

// ---- Test 2: AES-CTR keystream bit balance (via derive + fill) ----
static void test_aes_ctr_balance(int N_words) {
    std::cout << "\n=== AES-CTR keystream balance (words=" << N_words << ") ===\n";
    Params prm; prm.noise_entropy_bits = 128;
    // shrink LPN for unrelated tests not needed
    PubKey pk; SecKey sk; keygen(prm, pk, sk);
    RSeed seed; seed.nonce = make_nonce128();
    seed.ztag = prg_layer_ztag(pk.canon_tag, seed.nonce);

    uint8_t key[32]; uint64_t nonce;
    derive_aes_key(pk, sk, seed, Dom::PRF_R1, key, nonce);
    AesCtr256 prg; prg.init(key, nonce);
    std::vector<uint64_t> buf(N_words);
    prg.fill_u64(buf.data(), N_words);

    uint64_t ones = 0, bits = 0;
    std::array<uint64_t,256> hist{};
    for (auto w : buf) {
        ones += __builtin_popcountll(w);
        bits += 64;
        hist[w & 0xFF]++;
    }
    double frac = (double)ones / bits;
    double chi = chi2_uniform_256(hist, N_words);
    std::cout << "  bit_frac=" << frac << " (expect ~0.5)\n"
              << "  chi2_lo_byte=" << chi << "\n";
}

// ---- Test 3: small-param prf_R avalanche ----
static void test_prf_avalanche(int trials) {
    std::cout << "\n=== prf_R avalanche (reduced LPN params, trials=" << trials << ") ===\n";
    Params prm;
    prm.noise_entropy_bits = 64;
    prm.lpn_n = 256;
    prm.lpn_t = 512;
    prm.lpn_tau_num = 1;
    prm.lpn_tau_den = 8;
    prm.m_bits = 512;
    prm.n_bits = 1024;
    prm.h_col_wt = 16;
    prm.x_col_wt = 16;
    prm.err_wt = 16;
    prm.B = 337; // must divide 2^127-2

    PubKey pk; SecKey sk; keygen(prm, pk, sk);

    double sum_hd = 0;
    int n = 0;
    std::array<uint64_t, 127> bit_ones{};
    std::array<uint64_t, 256> out_hist{};

    auto t0 = std::chrono::steady_clock::now();
    for (int t = 0; t < trials; ++t) {
        RSeed s; s.nonce = make_nonce128();
        s.ztag = prg_layer_ztag(pk.canon_tag, s.nonce);
        Fp r = prf_R(pk, sk, s);
        for (int b = 0; b < 64; ++b) if ((r.lo >> b) & 1) bit_ones[b]++;
        for (int b = 0; b < 63; ++b) if ((r.hi >> b) & 1) bit_ones[64+b]++;
        out_hist[r.lo & 0xFF]++;

        // 1-bit seed flip avalanche
        RSeed s2 = s;
        s2.nonce.lo ^= 1ull << (t % 64);
        s2.ztag = prg_layer_ztag(pk.canon_tag, s2.nonce);
        Fp r2 = prf_R(pk, sk, s2);
        sum_hd += hamming_fp(r, r2);
        ++n;
    }
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    double mean_hd = sum_hd / n;
    int bias_flags = 0;
    for (int b = 0; b < 127; ++b) {
        double p = (double)bit_ones[b] / trials;
        if (std::fabs(p - 0.5) > 0.08) ++bias_flags; // looser for small n
    }
    double chi = chi2_uniform_256(out_hist, trials);
    std::cout << "  mean_hamming(R,R') 1bit_seed=" << mean_hd
              << " (expect ~63.5 for 127-bit)\n"
              << "  bit_bias_flags(>8pp)=" << bias_flags
              << " chi2_lo_byte=" << chi
              << " time_ms=" << ms << "\n";

    // cross-sk 1-bit flip on prf_k[0]
    RSeed sfix; sfix.nonce = make_nonce128();
    sfix.ztag = prg_layer_ztag(pk.canon_tag, sfix.nonce);
    Fp rA = prf_R(pk, sk, sfix);
    SecKey sk2 = sk;
    sk2.prf_k[0] ^= 1;
    Fp rB = prf_R(pk, sk2, sfix);
    std::cout << "  1bit prf_k flip hamming=" << hamming_fp(rA, rB)
              << " (expect large)\n";

    // related seeds XOR additivity crude test
    RSeed s0; s0.nonce = {csprng_u64(), csprng_u64()};
    s0.ztag = prg_layer_ztag(pk.canon_tag, s0.nonce);
    RSeed s1 = s0; s1.nonce.lo ^= 1; s1.ztag = prg_layer_ztag(pk.canon_tag, s1.nonce);
    RSeed s2 = s0; s2.nonce.hi ^= 1; s2.ztag = prg_layer_ztag(pk.canon_tag, s2.nonce);
    RSeed s3 = s0; s3.nonce.lo ^= 1; s3.nonce.hi ^= 1; s3.ztag = prg_layer_ztag(pk.canon_tag, s3.nonce);
    Fp r0 = prf_R(pk, sk, s0), r1 = prf_R(pk, sk, s1), r2 = prf_R(pk, sk, s2), r3 = prf_R(pk, sk, s3);
    bool affine = ((r0.lo ^ r1.lo ^ r2.lo) == r3.lo) && (((r0.hi ^ r1.hi ^ r2.hi) & MASK63) == (r3.hi & MASK63));
    std::cout << "  GF2-affine over 2 seed bits (expect 0): " << affine << "\n";
}

// ---- Test 4: full-param single-shot timing + determinism ----
static void test_full_param_prf() {
    std::cout << "\n=== Full-param prf_R smoke (lpn_n=4096,t=16384) ===\n";
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk; SecKey sk;
    auto t0 = std::chrono::steady_clock::now();
    keygen(prm, pk, sk);
    auto t1 = std::chrono::steady_clock::now();
    RSeed s; s.nonce = make_nonce128();
    s.ztag = prg_layer_ztag(pk.canon_tag, s.nonce);
    Fp a = prf_R(pk, sk, s);
    Fp b = prf_R(pk, sk, s);
    auto t2 = std::chrono::steady_clock::now();
    std::cout << "  keygen_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t1-t0).count()
              << " prf_R_x2_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(t2-t1).count()
              << " deterministic=" << (a.lo==b.lo && a.hi==b.hi)
              << " popcnt=" << popcnt_fp(a) << "\n";
    std::cout << "  NOTE: 10k full-param samples would be days-scale; use reduced params for stats.\n";
}

// ---- Test 5: LPN matrix row independence structure note ----
static void test_lpn_row_structure() {
    std::cout << "\n=== LPN row structure (not fixed public A) ===\n";
    Params prm;
    prm.lpn_n = 256; prm.lpn_t = 64; prm.lpn_tau_num = 1; prm.lpn_tau_den = 8;
    prm.m_bits = 256; prm.n_bits = 512; prm.h_col_wt = 16; prm.x_col_wt = 16; prm.err_wt = 16;
    prm.noise_entropy_bits = 32;
    PubKey pk; SecKey sk; keygen(prm, pk, sk);
    RSeed s; s.nonce = make_nonce128(); s.ztag = prg_layer_ztag(pk.canon_tag, s.nonce);

    // Two domains should produce different AES streams → different A rows
    uint8_t k1[32], k2[32]; uint64_t n1, n2;
    derive_aes_key(pk, sk, s, Dom::PRF_R1, k1, n1);
    derive_aes_key(pk, sk, s, Dom::PRF_R2, k2, n2);
    bool same_key = std::memcmp(k1, k2, 32) == 0 && n1 == n2;
    std::cout << "  AES keys equal across PRF_R1/R2 domains (expect 0): " << same_key << "\n";
    std::cout << "  Row matrix A is PRG-expanded per (sk,seed,dom), not fixed public Toeplitz for LPN ybits.\n";
    std::cout << "  toep_127 compresses ybits with separate TOEP AES stream (also sk-bound).\n";
}

int main() {
    std::cout << "PVAC LPN-PRF differential probe @ 071b0e9\n";
    test_mersenne_bias(200000);
    test_aes_ctr_balance(100000);
    test_prf_avalanche(256);   // reduced params
    test_lpn_row_structure();
    test_full_param_prf();
    std::cout << "\n=== Day-1 summary ===\n";
    std::cout << "If no FLAG lines and avalanche ~63.5 and non-affine, no cheap PRF bias found.\n";
    return 0;
}
