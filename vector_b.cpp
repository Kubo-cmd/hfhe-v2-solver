#include <pvac/pvac.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <map>
#include <algorithm>
#include <iomanip>

using namespace pvac;

static constexpr std::array<uint8_t,16> MAGIC = {
    'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'
};

static std::vector<uint8_t> readf(const char* p) {
    std::ifstream i(p, std::ios::binary);
    i.seekg(0, std::ios::end);
    auto n = i.tellg();
    i.seekg(0);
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
static Fp public_N(const PubKey& pk, const Cipher& c, uint32_t lid) {
    Fp acc = (lid == 0 && !c.c0.empty()) ? c.c0[0] : fp_from_u64(0);
    for (const auto& e : c.E) {
        if (e.layer_id != lid) continue;
        Fp t = fp_mul(e.w[0], pk.powg_B[e.idx]);
        acc = sgn_val(e.ch) > 0 ? fp_add(acc, t) : fp_sub(acc, t);
    }
    return acc;
}
static bool fp_eq(const Fp& a, const Fp& b) { return a.lo == b.lo && a.hi == b.hi; }
static bool fp_zero(const Fp& a) { return a.lo == 0 && a.hi == 0; }

// For small layers: count how many K-subsets of edges have term-sum == N
// (would mean remaining edges sum to 0 — noise free or cancel)
static uint64_t count_signal_hits(const std::vector<Fp>& terms, const Fp& N, int K) {
    int n = (int)terms.size();
    if (n < K || n > 28) return (uint64_t)-1; // skip too large
    std::vector<int> comb(K);
    for (int i = 0; i < K; ++i) comb[i] = i;
    uint64_t hits = 0;
    while (true) {
        Fp acc = fp_from_u64(0);
        for (int i = 0; i < K; ++i) acc = fp_add(acc, terms[comb[i]]);
        if (fp_eq(acc, N)) ++hits;
        // next combination
        int i = K - 1;
        while (i >= 0 && comb[i] == i + n - K) --i;
        if (i < 0) break;
        ++comb[i];
        for (int j = i + 1; j < K; ++j) comb[j] = comb[j - 1] + 1;
    }
    return hits;
}

// Dump full public facts for one layer
static void dump_layer_facts(const PubKey& pk, const Cipher& ct, uint32_t lid, size_t ci) {
    const Layer& L = ct.L[lid];
    std::cout << "\n=== FULL PUBLIC FACTS ct[" << ci << "] L" << lid << " ===\n";
    std::cout << "rule=" << (int)L.rule << " ztag=" << std::hex << L.seed.ztag
              << " nonce.lo=" << L.seed.nonce.lo << " nonce.hi=" << L.seed.nonce.hi << std::dec << "\n";
    if (!L.PC.empty()) {
        std::cout << "PC=";
        for (int i = 0; i < 32; ++i) std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)L.PC[0][i];
        std::cout << std::dec << "\n";
    }
    Fp N = public_N(pk, ct, lid);
    std::cout << "N.lo=" << std::hex << N.lo << " N.hi=" << N.hi << std::dec << "\n";

    std::vector<const Edge*> es;
    for (const auto& e : ct.E) if (e.layer_id == lid) es.push_back(&e);
    std::cout << "edges=" << es.size() << "\n";
    std::cout << "idx ch w.lo w.hi term.lo term.hi\n";
    for (size_t i = 0; i < es.size(); ++i) {
        const auto& e = *es[i];
        Fp term = fp_mul(e.w[0], pk.powg_B[e.idx]);
        if (sgn_val(e.ch) < 0) term = fp_neg(term);
        std::cout << e.idx << " " << (int)e.ch << " "
                  << std::hex << e.w[0].lo << " " << e.w[0].hi << " "
                  << term.lo << " " << term.hi << std::dec << "\n";
        if (i < 3) std::cout << "  sigma_popcnt=" << e.s.popcnt() << " nbits=" << e.s.nbits << "\n";
    }
}

int main() {
    auto pkb = readf("../hfhe-challenge/pk.bin");
    auto ctb = readf("../hfhe-challenge/secret.ct");
    auto pk = pvac_ser::deserialize_pubkey(pkb.data(), pkb.size());
    auto cts = load_cts(ctb);

    std::cout << "=== VECTOR B+C: multi-layer + full public dump ===\n";
    std::cout << "m_bits=" << pk.prm.m_bits << " n_bits=" << pk.prm.n_bits
              << " h_col_wt=" << pk.prm.h_col_wt
              << " x_col_wt=" << pk.prm.x_col_wt << " err_wt=" << pk.prm.err_wt << "\n";
    std::cout << "H rows=" << pk.H.size() << "\n";

    // Signal-subset hits for small layers (K=8)
    std::cout << "\n--- signal K=8 subset hits (sum==N means residual noise=0) ---\n";
    for (size_t ci = 0; ci < cts.size(); ++ci) {
        for (uint32_t lid = 0; lid < cts[ci].L.size(); ++lid) {
            if (cts[ci].L[lid].rule != RRule::BASE) continue;
            std::vector<Fp> terms;
            for (const auto& e : cts[ci].E) {
                if (e.layer_id != lid) continue;
                Fp t = fp_mul(e.w[0], pk.powg_B[e.idx]);
                if (sgn_val(e.ch) < 0) t = fp_neg(t);
                terms.push_back(t);
            }
            Fp N = public_N(pk, cts[ci], lid);
            if ((int)terms.size() <= 28) {
                uint64_t hits = count_signal_hits(terms, N, 8);
                std::cout << "ct[" << ci << "] L" << lid << " n=" << terms.size()
                          << " K8_hits=" << hits << "\n";
            } else {
                std::cout << "ct[" << ci << "] L" << lid << " n=" << terms.size()
                          << " K8_hits=SKIP(n>28)\n";
            }
        }
    }

    // Cross-layer seed uniqueness
    std::cout << "\n--- seed uniqueness across all BASE layers ---\n";
    std::map<std::pair<uint64_t,uint64_t>, int> nonce_count;
    std::map<uint64_t, int> ztag_count;
    for (const auto& ct : cts) {
        for (const auto& L : ct.L) {
            if (L.rule != RRule::BASE) continue;
            nonce_count[{L.seed.nonce.lo, L.seed.nonce.hi}]++;
            ztag_count[L.seed.ztag]++;
        }
    }
    int nonce_dups = 0, ztag_dups = 0;
    for (auto& kv : nonce_count) if (kv.second > 1) ++nonce_dups;
    for (auto& kv : ztag_count) if (kv.second > 1) ++ztag_dups;
    std::cout << "unique_nonces=" << nonce_count.size()
              << " dup_nonce_keys=" << nonce_dups
              << " unique_ztags=" << ztag_count.size()
              << " dup_ztag_keys=" << ztag_dups << "\n";

    // Edge counts as depth proxy
    std::cout << "\n--- edge counts (depth proxy) ---\n";
    for (size_t ci = 0; ci < cts.size(); ++ci) {
        std::cout << "ct[" << ci << "]:";
        for (uint32_t lid = 0; lid < cts[ci].L.size(); ++lid) {
            int n = 0;
            for (const auto& e : cts[ci].E) if (e.layer_id == lid) ++n;
            std::cout << " L" << lid << "=" << n;
        }
        std::cout << "\n";
    }

    // Full dump for length + first data block
    dump_layer_facts(pk, cts[0], 0, 0);
    dump_layer_facts(pk, cts[0], 1, 0);
    dump_layer_facts(pk, cts[1], 0, 1);

    // Algebraic: for same-idx opposite pairs, compute R2 candidates
    // and check if sqrt-style relation links layers of same ct
    std::cout << "\n--- same-idx opp pair residual analysis ---\n";
    int pairs = 0;
    for (size_t ci = 0; ci < cts.size(); ++ci) {
        for (uint32_t lid = 0; lid < cts[ci].L.size(); ++lid) {
            std::map<uint16_t, std::vector<const Edge*>> by;
            for (const auto& e : cts[ci].E)
                if (e.layer_id == lid) by[e.idx].push_back(&e);
            for (auto& [idx, es] : by) {
                if (es.size() != 2) continue;
                if (es[0]->ch == es[1]->ch) continue;
                ++pairs;
                // residual signed weight sum
                Fp dw = es[0]->ch == SGN_P ? es[0]->w[0] : fp_neg(es[0]->w[0]);
                dw = fp_add(dw, es[1]->ch == SGN_P ? es[1]->w[0] : fp_neg(es[1]->w[0]));
                // residual term = dw * g
                Fp term = fp_mul(dw, pk.powg_B[idx]);
                // Is term a multiple of N? term * inv(N) small?
                Fp N = public_N(pk, cts[ci], lid);
                if (!fp_zero(N)) {
                    Fp q = fp_mul(term, fp_inv(N));
                    // check if q is small integer
                    for (uint64_t k = 1; k <= 64; ++k) {
                        if (fp_eq(q, fp_from_u64(k)) || fp_eq(q, fp_neg(fp_from_u64(k)))) {
                            std::cout << "HIT term/N = +/-" << k
                                      << " ct" << ci << " L" << lid << " idx" << idx << "\n";
                        }
                    }
                }
            }
        }
    }
    std::cout << "same_idx_opp_pairs_analyzed=" << pairs << "\n";

    return 0;
}
