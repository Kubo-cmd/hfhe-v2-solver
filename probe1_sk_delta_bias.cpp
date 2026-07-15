// Day-7 Probe 1: Sk-Specific PRF Delta-Bias
// Fix a local known sk; for every 1-bit seed delta d (0..126, i.e. 127-bit field),
// generate N seed pairs (s, s XOR delta) and measure HAMMING distance
// between prf_R(pk,sk,s) and prf_R(pk,sk,s^delta). Compare the
// *per-delta* mean HD against the field-wide expectation (~63.5) using a
// z-test. Generic prior (prf_n20k) only checked GLOBAL bit bias across
// all sk — this catches sk-correlated delta bias (linear equations on sk bits).
//
// Build:
//   clang++ -std=c++17 -O2 -mcpu=apple-m2 -I../pvac_hfhe_cpp/include probe1_sk_delta_bias.cpp -o probe1_sk_delta_bias
// Run:
//   ./probe1_sk_delta_bias --samples 10000
#include <pvac/pvac.hpp>
#include <iostream>
#include <vector>
#include <array>
#include <cmath>
#include <cstring>
#include <random>
#include <chrono>

using namespace pvac;

static int hamming_fp(const Fp& a, const Fp& b) {
    return __builtin_popcountll(a.lo ^ b.lo)
         + __builtin_popcountll((a.hi ^ b.hi) & MASK63);
}

int main(int argc, char** argv) {
    int N = 10000;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind("--samples", 0) == 0 && i+1 < argc) N = std::atoi(argv[++i]);
    }
    std::cout << "Probe1 sk-specific PRF delta-bias @ 071b0e9  N=" << N << "\n";

    Params prm;
    prm.B = 14; prm.m_bits = 128; prm.n_bits = 256;
    prm.h_col_wt = 8; prm.x_col_wt = 8; prm.err_wt = 8;
    prm.noise_entropy_bits = 80;
    prm.edge_budget = 200; prm.lpn_n = 64; prm.lpn_t = 24;
    prm.lpn_tau_num = 1; prm.lpn_tau_den = 2;
    PubKey pk; SecKey sk;
    keygen(prm, pk, sk);

    // Seed RNG for (s) selection — the *delta* is fixed per column, s is random.
    std::mt19937_64 rng(0x5EED1234ULL);
    auto rnd_nonce = [&]() {
        RSeed s;
        s.nonce.lo = rng(); s.nonce.hi = rng() & MASK63;
        s.ztag  = prg_layer_ztag(pk.canon_tag, s.nonce);
        return s;
    };

    const int BITS = 127;                 // 127-bit field width
    std::vector<double> sum_hd(BITS, 0.0);
    std::vector<double> sum_hd2(BITS, 0.0);
    std::vector<int> cnt(BITS, 0);

    auto t0 = std::chrono::steady_clock::now();
    for (int t = 0; t < N; ++t) {
        RSeed s = rnd_nonce();
        Fp r0 = prf_R(pk, sk, s);
        for (int b = 0; b < BITS; ++b) {
            RSeed s2 = s;
            if (b < 64)      s2.nonce.lo ^= (1ULL << b);
            else if (b < 127) s2.nonce.hi ^= (1ULL << (b - 64));
            // b==126 guarded by MASK63 -> hi bit 63 never set, so max meaningful is 126
            if (b >= 127) continue;
            Fp r1 = prf_R(pk, sk, s2);
            double hd = (double)hamming_fp(r0, r1);
            sum_hd[b]  += hd;
            sum_hd2[b] += hd*hd;
            cnt[b]++;
        }
    }
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                 std::chrono::steady_clock::now() - t0).count();

    // Global mean across all (delta, sample) pairs for z-reference.
    double all_sum = 0; int all_n = 0;
    for (int b = 0; b < BITS; ++b) { all_sum += sum_hd[b]; all_n += cnt[b]; }
    double grand = all_sum / all_n;

    // Per-delta z-test vs grand mean; Bonferroni over BITS deltas.
    const double bonf = 0.05 / BITS;   // family-wise alpha
    int flags = 0;
    double max_abs_z = 0;
    int max_z_bit = -1;
    std::cout << "  grand_mean_HD=" << grand << " (expect ~63.5)\n";
    std::cout << "  per-delta z-test (Bonferroni alpha=" << bonf << "):\n";
    for (int b = 0; b < BITS; ++b) {
        if (cnt[b] == 0) continue;
        double mean = sum_hd[b] / cnt[b];
        double var  = std::max(0.0, sum_hd2[b]/cnt[b] - mean*mean);
        double se = std::sqrt(var / cnt[b]);
        double z = (mean - grand) / (se + 1e-12);
        if (std::fabs(z) > max_abs_z) { max_abs_z = std::fabs(z); max_z_bit = b; }
        // two-sided p via normal approx; flag if |z| > z_{1-bonf/2}
        // z_{0.975 + ..} ~ 3.48 for bonf=0.05/127
        if (std::fabs(z) > 3.48) { ++flags; }
    }
    std::cout << "  max|z|=" << max_abs_z << " at bit=" << max_z_bit << "\n";
    std::cout << "  FLAGS(>3.48, bonf " << bonf << ")=" << flags << "\n";
    std::cout << "  time_ms=" << ms << "\n";
    if (flags == 0)
        std::cout << "  VERDICT: no sk-specific delta bias detected (per-delta HD ~ grand mean). NO linear sk equations.\n";
    else
        std::cout << "  VERDICT: SIGNIFICANT per-delta HD deviation -> possible sk-correlated leakage. LEAD.\n";
    std::cout << "PROBE1_DONE\n";
    return 0;
}
