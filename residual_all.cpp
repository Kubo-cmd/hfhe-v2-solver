#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <cstring>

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
    if (in.size() < MAGIC.size() || !std::equal(MAGIC.begin(), MAGIC.end(), in.begin()))
        throw std::runtime_error("bad magic");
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
static bool eq_pt(const RistrettoPoint& a, const RistrettoPoint& b) {
    return std::equal(a.begin(), a.end(), b.begin());
}
static bool rcom_zero(const std::array<uint8_t,32>& r) {
    for (auto b : r) if (b) return false;
    return true;
}

static void analyze_bundle(const char* tag, const char* pkpath, const char* ctpath) {
    std::cout << "\n======== " << tag << " ========\n";
    auto pkb = readf(pkpath);
    auto ctb = readf(ctpath);
    auto pk = pvac_ser::deserialize_pubkey(pkb.data(), pkb.size());
    auto cts = load_cts(ctb);
    std::cout << "cts=" << cts.size() << " noise_entropy=" << pk.prm.noise_entropy_bits << "\n";

    int rcom_nonzero = 0, pc_empty = 0, layers = 0, base = 0, prod = 0;
    int wrap_like = 0; // exactly 2 BASE
    for (const auto& ct : cts) {
        int b = 0, p = 0;
        for (const auto& L : ct.L) {
            ++layers;
            if (L.rule == RRule::BASE) { ++base; ++b; }
            else { ++prod; ++p; }
            if (!rcom_zero(L.R_com)) ++rcom_nonzero;
            if (L.PC.empty() && L.rule == RRule::BASE) ++pc_empty;
        }
        if (b == 2 && p == 0) ++wrap_like;
    }
    std::cout << "layers=" << layers << " base=" << base << " prod=" << prod
              << " wrap_like_cts=" << wrap_like
              << " rcom_nonzero_after_deser=" << rcom_nonzero
              << " base_pc_empty=" << pc_empty << "\n";

    // Recompute public R_com from seed (no R) and check if anything useful
    // After deser R_com is zero; recompute from public seed fields
    int rcom_recompute_ok = 0;
    for (const auto& ct : cts) {
        for (const auto& L : ct.L) {
            if (L.rule != RRule::BASE) continue;
            std::vector<Fp> fakeR(1, fp_from_u64(1));
            auto rc = compute_R_com_base(pk.canon_tag, L.seed.ztag, L.seed.nonce.lo, L.seed.nonce.hi, fakeR);
            // independent of R content — any R slots size 1 gives same
            std::vector<Fp> fakeR2(1, fp_from_u64(2));
            auto rc2 = compute_R_com_base(pk.canon_tag, L.seed.ztag, L.seed.nonce.lo, L.seed.nonce.hi, fakeR2);
            if (rc == rc2) ++rcom_recompute_ok; // always true if R not hashed
        }
    }
    std::cout << "rcom_independent_of_R=" << rcom_recompute_ok << "/" << base << "\n";

    // PC: try open with rho=0 and random Rinv guesses from N/v for small v
    int pc_rho0_hits = 0;
    for (size_t ci = 0; ci < std::min(cts.size(), (size_t)3); ++ci) {
        for (uint32_t lid = 0; lid < cts[ci].L.size(); ++lid) {
            if (cts[ci].L[lid].rule != RRule::BASE || cts[ci].L[lid].PC.empty()) continue;
            Fp N = public_N(pk, cts[ci], lid);
            for (uint64_t v = 1; v <= 200; ++v) {
                Fp R = fp_mul(N, fp_inv(fp_from_u64(v)));
                Fp Rinv = fp_inv(R);
                auto pc = pedersen_commit(sc_from_fp_signed(Rinv), sc_zero());
                if (eq_pt(pc, cts[ci].L[lid].PC[0])) {
                    ++pc_rho0_hits;
                    std::cout << "  PC_rho0 HIT ct" << ci << " L" << lid << " v=" << v << "\n";
                }
            }
        }
    }
    std::cout << "pc_rho0_hits_first3cts=" << pc_rho0_hits << "\n";

    // fuse/ct_add identity: public N after "virtual sum" is just N0+N1 with different R — not plaintext
    if (!cts.empty() && cts[0].L.size() >= 2) {
        Fp N0 = public_N(pk, cts[0], 0);
        Fp N1 = public_N(pk, cts[0], 1);
        Fp Nsum = fp_add(N0, N1); // NOT Enc(v) linear form; different R factors
        std::cout << "ct0 N0+N1 is NOT a valid single-layer N (different R0,R1)\n";
        std::cout << "Nsum_zero=" << (Nsum.lo==0 && Nsum.hi==0) << "\n";
    }
}

// Known-key residual: prove PC binds Rinv and fuse decrypt works; public cannot open PC
static void known_key_residuals() {
    std::cout << "\n======== KNOWN-KEY RESIDUALS ========\n";
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk; SecKey sk; keygen(prm, pk, sk);

    std::string msg = "test_private_key_data";
    auto wraps = enc_text(pk, sk, msg);
    std::string got = dec_text(pk, sk, wraps);
    std::cout << "enc_text roundtrip_ok=" << (got == msg) << " n_cts=" << wraps.size()
              << " L0_layers=" << wraps[0].L.size() << "\n";

    // R_com independent of R
    Layer L = wraps[0].L[0];
    auto R = prf_R_slots(pk, sk, L.seed, 1);
    auto rc1 = compute_R_com_base(pk.canon_tag, L.seed.ztag, L.seed.nonce.lo, L.seed.nonce.hi, R);
    std::vector<Fp> wrong = { fp_from_u64(12345) };
    auto rc2 = compute_R_com_base(pk.canon_tag, L.seed.ztag, L.seed.nonce.lo, L.seed.nonce.hi, wrong);
    std::cout << "R_com ignores R content: " << (rc1 == rc2) << "\n";

    // PC verifies with correct Rinv + rho
    Fp R0 = R[0];
    Fp Rinv = fp_inv(R0);
    Sha256 h; h.init();
    h.update(Dom::PRF_RHO, strlen(Dom::PRF_RHO));
    for (int k = 0; k < 4; k++) sha256_acc_u64(h, sk.prf_k[k]);
    sha256_acc_u64(h, L.seed.nonce.lo);
    sha256_acc_u64(h, L.seed.nonce.hi);
    sha256_acc_u64(h, 0);
    uint8_t rho_b[32]; h.finish(rho_b);
    Scalar rho = sc_reduce256(rho_b);
    auto pc_ok = pedersen_commit(sc_from_fp_signed(Rinv), rho);
    std::cout << "PC matches with correct Rinv+rho: " << eq_pt(pc_ok, L.PC[0]) << "\n";
    auto pc_wrong = pedersen_commit(sc_from_fp_signed(Rinv), sc_zero());
    std::cout << "PC matches with rho=0: " << eq_pt(pc_wrong, L.PC[0]) << "\n";

    // fuse is ct_add of two independent encs — public N0+N1 != (v)*something without R
    Fp v = pack_15_bytes_to_fp((const uint8_t*)"hello private!!", 15);
    Cipher w2 = enc_fp_wrapped_depth(pk, sk, v, 0);
    Fp N0 = public_N(pk, w2, 0);
    Fp N1 = public_N(pk, w2, 1);
    std::vector<uint8_t> st(w2.L.size(), 0);
    std::vector<std::vector<Fp>> cache(w2.L.size());
    Fp r0 = layer_R_cached(pk, sk, w2, 0, st, cache)[0];
    Fp r1 = layer_R_cached(pk, sk, w2, 1, st, cache)[0];
    Fp rec = fp_add(fp_mul(N0, fp_inv(r0)), fp_mul(N1, fp_inv(r1)));
    std::cout << "N0/R0+N1/R1==v: " << (rec.lo==v.lo && rec.hi==v.hi) << "\n";
    std::cout << "N0+N1 alone recovers v: " << (fp_add(N0,N1).lo==v.lo) << " (expect 0)\n";

    // Public ct_add of two wraps does not cancel m across different wrappers
    Cipher a = enc_fp_wrapped_depth(pk, sk, v, 0);
    Cipher b = enc_fp_wrapped_depth(pk, sk, fp_neg(v), 0);
    Cipher sum = ct_add(pk, a, b); // should decrypt to 0
    Fp dsum = dec_value(pk, sk, sum);
    std::cout << "ct_add(Enc(v),Enc(-v)) dec==0: " << (dsum.lo==0 && dsum.hi==0)
              << " layers=" << sum.L.size() << "\n";
}

int main() {
    known_key_residuals();
    analyze_bundle("FINAL_v2", "../hfhe-challenge/pk.bin", "../hfhe-challenge/secret.ct");
    analyze_bundle("INTERMEDIATE_v2pre", "/tmp/pk_v2pre.bin", "/tmp/secret_v2pre.ct");
    std::cout << "\n=== FINAL VERDICT ===\n";
    std::cout << "R_com: public, independent of R, not an oracle\n";
    std::cout << "PC: Pedersen binds Rinv with secret rho; no public open\n";
    std::cout << "fuse/ct_add: layer concat only; no residual that yields v\n";
    std::cout << "wrap: N0=(v+m)R0 N1=(-m)R1; needs sk to finish\n";
    std::cout << "intermediate same format as final (weaker payload size only)\n";
    std::cout << "KEY NOT RECOVERED — no ciphertext-only break found\n";
    return 0;
}
