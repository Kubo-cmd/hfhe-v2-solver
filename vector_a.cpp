#include <pvac/pvac.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <map>
#include <set>
#include <algorithm>
#include <iomanip>
#include <cmath>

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

static bool fp_eq(const Fp& a, const Fp& b) {
    return a.lo == b.lo && a.hi == b.hi;
}
static bool fp_zero(const Fp& a) { return a.lo == 0 && a.hi == 0; }

static void print_fp(const char* tag, const Fp& x) {
    std::cout << tag << "(" << std::hex << x.lo << "," << x.hi << std::dec << ")";
}

// Count printable bytes if we interpret Fp as 15-byte pack
static int printable_score(const Fp& x) {
    uint8_t b[15];
    unpack_fp_to_15_bytes(x, b);
    int sc = 0;
    for (int i = 0; i < 15; ++i) {
        if (b[i] >= 32 && b[i] < 127) ++sc;
        else if (b[i] == 0) sc += 0; // pad zeros ok on trailing
    }
    return sc;
}

static void dump_bytes(const Fp& x) {
    uint8_t b[15];
    unpack_fp_to_15_bytes(x, b);
    std::cout << "\"";
    for (int i = 0; i < 15; ++i) {
        char c = (char)b[i];
        if (c >= 32 && c < 127) std::cout << c;
        else std::cout << ".";
    }
    std::cout << "\"";
}

struct EdgeView {
    size_t ei;
    uint16_t idx;
    uint8_t ch;
    Fp w;
    Fp term; // signed w * g
};

int main() {
    auto pkb = readf("../hfhe-challenge/pk.bin");
    auto ctb = readf("../hfhe-challenge/secret.ct");
    auto pk = pvac_ser::deserialize_pubkey(pkb.data(), pkb.size());
    auto cts = load_cts(ctb);

    std::cout << "=== VECTOR A: field algebra on live secret.ct ===\n";
    std::cout << "cts=" << cts.size() << " B=" << pk.prm.B
              << " p=2^127-1\n\n";

    long total_same_idx_opp = 0;
    long total_zero_pair = 0;
    long total_zero_triple = 0;
    long total_ratio_small = 0;

    // Collect N0/N1 ratios across all blocks for structure
    std::vector<Fp> n0_list, n1_list;

    for (size_t ci = 0; ci < cts.size(); ++ci) {
        const Cipher& ct = cts[ci];
        std::cout << "---- ct[" << ci << "] layers=" << ct.L.size()
                  << " edges=" << ct.E.size() << " ----\n";

        for (uint32_t lid = 0; lid < ct.L.size(); ++lid) {
            if (ct.L[lid].rule != RRule::BASE) {
                std::cout << "  L" << lid << " PROD pa=" << ct.L[lid].pa
                          << " pb=" << ct.L[lid].pb << "\n";
                continue;
            }

            Fp N = public_N(pk, ct, lid);
            if (lid == 0) n0_list.push_back(N);
            if (lid == 1) n1_list.push_back(N);

            std::vector<EdgeView> ev;
            for (size_t i = 0; i < ct.E.size(); ++i) {
                const auto& e = ct.E[i];
                if (e.layer_id != lid) continue;
                Fp t = fp_mul(e.w[0], pk.powg_B[e.idx]);
                if (sgn_val(e.ch) < 0) t = fp_neg(t);
                ev.push_back({i, e.idx, e.ch, e.w[0], t});
            }

            // Verify sum(terms) == N
            Fp sum = fp_from_u64(0);
            for (auto& x : ev) sum = fp_add(sum, x.term);
            bool sum_ok = fp_eq(sum, N);
            std::cout << "  L" << lid << " edges=" << ev.size()
                      << " sum_terms==N? " << sum_ok << " ";
            print_fp("N", N);
            std::cout << "\n";

            // Index histogram + same-idx opposite sign
            std::map<uint16_t, std::vector<size_t>> by_idx;
            for (size_t i = 0; i < ev.size(); ++i) by_idx[ev[i].idx].push_back(i);

            int multi = 0, same_opp = 0;
            for (auto& [idx, ids] : by_idx) {
                if (ids.size() > 1) ++multi;
                if (ids.size() == 2 && ev[ids[0]].ch != ev[ids[1]].ch) {
                    ++same_opp;
                    ++total_same_idx_opp;
                    // delta_w = s1*w1 + s2*w2  (g cancels)
                    Fp dw = ev[ids[0]].ch == SGN_P ? ev[ids[0]].w : fp_neg(ev[ids[0]].w);
                    dw = fp_add(dw, ev[ids[1]].ch == SGN_P ? ev[ids[1]].w : fp_neg(ev[ids[1]].w));
                    // term sum for these two = dw * g
                    Fp tsum = fp_add(ev[ids[0]].term, ev[ids[1]].term);
                    // If pure noise cancel: tsum == 0
                    if (fp_zero(tsum)) {
                        std::cout << "    ZERO-SUM same-idx=" << idx << " (noise cancel?)\n";
                        ++total_zero_pair;
                    }
                }
            }
            std::cout << "    unique_idx=" << by_idx.size()
                      << " multi=" << multi
                      << " same_idx_opp=" << same_opp << "\n";

            // Pairwise: signed term sum zero (N2 cancel after merge?)
            size_t n = ev.size();
            int z2 = 0;
            for (size_t i = 0; i < n; ++i) {
                for (size_t j = i + 1; j < n; ++j) {
                    if (fp_zero(fp_add(ev[i].term, ev[j].term))) {
                        ++z2;
                        ++total_zero_pair;
                    }
                    // weight ratio: w_i / w_j  (R cancels if same layer)
                    // look for small integer ratios (unlikely for random coef)
                    if (!fp_zero(ev[j].w)) {
                        Fp ratio = fp_mul(ev[i].w, fp_inv(ev[j].w));
                        for (uint64_t k = 1; k <= 32; ++k) {
                            if (fp_eq(ratio, fp_from_u64(k)) ||
                                fp_eq(ratio, fp_neg(fp_from_u64(k)))) {
                                ++total_ratio_small;
                                std::cout << "    SMALL RATIO " << k
                                          << " edges " << i << "/" << j << "\n";
                            }
                        }
                    }
                }
            }
            // triples zero-sum (N3?)
            int z3 = 0;
            if (n <= 60) {
                for (size_t i = 0; i < n; ++i)
                for (size_t j = i + 1; j < n; ++j)
                for (size_t k = j + 1; k < n; ++k) {
                    Fp s3 = fp_add(fp_add(ev[i].term, ev[j].term), ev[k].term);
                    if (fp_zero(s3)) {
                        ++z3;
                        ++total_zero_triple;
                    }
                }
            }
            std::cout << "    zero_pairs=" << z2 << " zero_triples=" << z3 << "\n";

            // PC present?
            std::cout << "    PC=" << ct.L[lid].PC.size()
                      << " ztag=" << std::hex << ct.L[lid].seed.ztag
                      << " nonce=(" << ct.L[lid].seed.nonce.lo << ","
                      << ct.L[lid].seed.nonce.hi << ")" << std::dec << "\n";
        }

        // Cross-layer: ratio N0/N1
        if (ct.L.size() >= 2 && ct.L[0].rule == RRule::BASE && ct.L[1].rule == RRule::BASE) {
            Fp N0 = public_N(pk, ct, 0);
            Fp N1 = public_N(pk, ct, 1);
            if (!fp_zero(N1)) {
                Fp r = fp_mul(N0, fp_inv(N1));
                // r = (v+m)/(-m) * (R0/R1) = -(v/m + 1) * (R0/R1)
                std::cout << "  N0/N1=";
                print_fp("", r);
                std::cout << " printable_if_as_v? score=" << printable_score(r) << " ";
                dump_bytes(r);
                std::cout << "\n";
            }
        }
        std::cout << "\n";
    }

    // Multi-block: are any N0 equal / related?
    std::cout << "=== multi-block N relations ===\n";
    int equal_n0 = 0, equal_n1 = 0;
    for (size_t i = 0; i < n0_list.size(); ++i)
    for (size_t j = i + 1; j < n0_list.size(); ++j) {
        if (fp_eq(n0_list[i], n0_list[j])) ++equal_n0;
        if (i < n1_list.size() && j < n1_list.size() && fp_eq(n1_list[i], n1_list[j])) ++equal_n1;
    }
    std::cout << "equal_N0_pairs=" << equal_n0 << " equal_N1_pairs=" << equal_n1 << "\n";

    // For length ct[0]: try interpret N0/N1 with small integer v hypothesis fails without R
    // But report edge structure only
    std::cout << "\n=== SUMMARY ===\n";
    std::cout << "total_same_idx_opp=" << total_same_idx_opp << "\n";
    std::cout << "total_zero_pair_events=" << total_zero_pair << "\n";
    std::cout << "total_zero_triple_events=" << total_zero_triple << "\n";
    std::cout << "total_small_integer_weight_ratios=" << total_ratio_small << "\n";
    std::cout << "\nINTERPRETATION:\n";
    std::cout << "- sum(signed w*g) == N holds (public linear form exact)\n";
    std::cout << "- weight ratios cancel R but coefs are full-field random (expect no small ratios)\n";
    std::cout << "- zero-sum pairs/triples would mark pure canceling noise; count above\n";
    std::cout << "- N0/N1 = -(v/m+1)*(R0/R1) still hides v behind unknown m,R0,R1\n";
    return 0;
}
