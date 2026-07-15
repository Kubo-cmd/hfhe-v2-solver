#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include <iostream>
#include <vector>
#include <map>
#include <cmath>
#include <iomanip>

using namespace pvac;

static Fp public_layer(const PubKey& pk, const Cipher& c, uint32_t layer_id) {
    Fp acc = (layer_id == 0 && !c.c0.empty()) ? c.c0[0] : fp_from_u64(0);
    for (const auto& e : c.E) {
        if (e.layer_id != layer_id) continue;
        Fp term = fp_mul(e.w[0], pk.powg_B[e.idx]);
        acc = sgn_val(e.ch) > 0 ? fp_add(acc, term) : fp_sub(acc, term);
    }
    return acc;
}

static void dump_edges(const PubKey& pk, const Cipher& c, const SecKey& sk, size_t ct_idx) {
    std::vector<uint8_t> st(c.L.size(), 0);
    std::vector<std::vector<Fp>> cache(c.L.size());
    std::cout << "ct[" << ct_idx << "] layers=" << c.L.size() << " edges=" << c.E.size() << "\n";
    for (size_t li = 0; li < c.L.size(); ++li) {
        Fp R = layer_R_cached(pk, sk, c, (uint32_t)li, st, cache)[0];
        Fp N = public_layer(pk, c, (uint32_t)li);
        Fp v_like = fp_mul(N, fp_inv(R));
        std::cout << "  L" << li << " N*Rinv = (" << std::hex << v_like.lo << "," << v_like.hi << std::dec << ")\n";
        std::cout << "  R=(" << std::hex << R.lo << "," << R.hi << std::dec << ")\n";
    }
    // For each edge, w / R[layer] should be the coefficient
    st.assign(c.L.size(), 0);
    cache.assign(c.L.size(), {});
    std::map<uint32_t, std::vector<Fp>> coef_by_layer;
    for (const auto& e : c.E) {
        Fp R = layer_R_cached(pk, sk, c, e.layer_id, st, cache)[0];
        Fp coef = fp_mul(e.w[0], fp_inv(R));
        coef_by_layer[e.layer_id].push_back(coef);
        // check if coef is "small" printable-ish when multiplied by g?
    }
    // reconstruct value from public N / R
    Fp v = dec_value(pk, sk, c);
    std::cout << "  dec=(" << std::hex << v.lo << "," << v.hi << std::dec << ")\n";
    uint8_t b[15];
    unpack_fp_to_15_bytes(v, b);
    std::cout << "  bytes=";
    for (int i=0;i<15;i++) {
        char ch = b[i];
        if (ch>=32 && ch<127) std::cout << ch; else std::cout << ".";
    }
    std::cout << "\n";
}

// Try: for wrapped cipher with two BASE layers,
// N0 = (v+m) R0, N1 = (-m) R1
// Is there any public relation using PC?
static void try_pc_oracle(const PubKey& pk, const Cipher& c, const SecKey& sk, Fp true_v) {
    if (c.L.size() != 2) return;
    std::vector<uint8_t> st(2,0);
    std::vector<std::vector<Fp>> cache(2);
    Fp R0 = layer_R_cached(pk, sk, c, 0, st, cache)[0];
    Fp R1 = layer_R_cached(pk, sk, c, 1, st, cache)[0];
    Fp N0 = public_layer(pk, c, 0);
    Fp N1 = public_layer(pk, c, 1);
    Fp vm = fp_mul(N0, fp_inv(R0)); // v+m
    Fp nm = fp_mul(N1, fp_inv(R1)); // -m
    Fp rec = fp_add(vm, nm);
    bool ok = rec.lo == true_v.lo && rec.hi == true_v.hi;
    std::cout << "  wrap_reconstruct_ok=" << ok << "\n";

    // Check PC equals pedersen(Rinv, rho)
    if (!c.L[0].PC.empty()) {
        Fp Rinv = fp_inv(R0);
        Scalar sc = sc_from_fp_signed(Rinv);
        // recompute rho
        Sha256 h; h.init();
        h.update(Dom::PRF_RHO, strlen(Dom::PRF_RHO));
        for (int k=0;k<4;k++) sha256_acc_u64(h, sk.prf_k[k]);
        sha256_acc_u64(h, c.L[0].seed.nonce.lo);
        sha256_acc_u64(h, c.L[0].seed.nonce.hi);
        sha256_acc_u64(h, 0);
        uint8_t rho_bytes[32]; h.finish(rho_bytes);
        Scalar rho = sc_reduce256(rho_bytes);
        auto pc = pedersen_commit(sc, rho);
        bool pc_ok = std::equal(pc.begin(), pc.end(), c.L[0].PC[0].begin());
        std::cout << "  pc0_ok=" << pc_ok << "\n";
    }
}

// Attack idea: edge weight ratios cancel R.
// Among edges of same layer, w_i / w_j = coef_i / coef_j.
// Signal last edge encodes target; if we could identify which edges form a closed relation...
// For N2: two edges encode delta: s1*c1*g1 + s2*c2*g2 = delta (before *R)
// so s1*w1*g1 + s2*w2*g2 = delta*R, and these two alone related.
static void analyze_edge_algebra(const PubKey& pk, const Cipher& c) {
    for (uint32_t lid = 0; lid < c.L.size(); ++lid) {
        std::vector<const Edge*> es;
        for (const auto& e : c.E) if (e.layer_id == lid) es.push_back(&e);
        std::cout << "  layer " << lid << " edge count " << es.size() << "\n";
        // Look for pairs whose signed weighted g-sum is "related" - hard without R
        // Instead: histogram of idx usage
        std::map<int,int> idx_use;
        for (auto* e : es) idx_use[e->idx]++;
        int multi = 0;
        for (auto& [i,c] : idx_use) if (c>1) multi++;
        std::cout << "    unique_idx=" << idx_use.size() << " multi=" << multi << "\n";
    }
}

int main() {
    Params prm;
    prm.noise_entropy_bits = 128.0;
    PubKey pk; SecKey sk;
    keygen(prm, pk, sk);

    std::string msg = "hello private key!";
    auto cts = enc_text(pk, sk, msg);
    std::cout << "msg='" << msg << "' len=" << msg.size() << " cts=" << cts.size() << "\n";
    std::cout << "roundtrip='" << dec_text(pk, sk, cts) << "'\n\n";

    for (size_t i = 0; i < cts.size(); ++i) {
        dump_edges(pk, cts[i], sk, i);
        if (i == 0) {
            // length
            try_pc_oracle(pk, cts[i], sk, fp_from_u64(msg.size()));
        } else {
            size_t pos = (i-1)*15;
            size_t take = std::min((size_t)15, msg.size()-pos);
            Fp x = pack_15_bytes_to_fp((const uint8_t*)msg.data()+pos, take);
            try_pc_oracle(pk, cts[i], sk, x);
        }
        analyze_edge_algebra(pk, cts[i]);
        std::cout << "\n";
    }

    // Key question: can we recover length without sk?
    // length is small integer 0..315. Without oracle, N0=(len+m)R0, N1=(-m)R1
    // Brute force len doesn't work without check.

    // Unless... PC or something else.
    // Or: m is random in Fp - full entropy.

    // Check whether R_com in memory (not serialized) would still work as oracle for RAW vs WRAP
    {
        Cipher raw = enc_fp_raw_depth(pk, sk, fp_from_u64(42), 2);
        Cipher wrap = enc_fp_wrapped_depth(pk, sk, fp_from_u64(42), 2);
        std::cout << "raw layers=" << raw.L.size() << " R_com set=" << (raw.L[0].R_com[0] || raw.L[0].R_com[1]) << "\n";
        std::cout << "wrap layers=" << wrap.L.size() << "\n";
        // Note: after cdc6a52, R_com does NOT depend on R, so always "matches"
        Fp N = public_layer(pk, raw, 0);
        for (uint64_t guess : {41ull, 42ull, 43ull}) {
            Fp r = fp_mul(N, fp_inv(fp_from_u64(guess)));
            auto d = compute_R_com_base(pk.canon_tag, raw.L[0].seed.ztag, raw.L[0].seed.nonce.lo, raw.L[0].seed.nonce.hi, {r});
            bool match = d == raw.L[0].R_com;
            std::cout << " raw guess " << guess << " rcom_match=" << match << "\n";
        }
    }

    return 0;
}
