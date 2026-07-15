#include <pvac/pvac.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <filesystem>
#include <cmath>

using namespace pvac;
namespace fs = std::filesystem;

static constexpr std::array<uint8_t,16> BUNDLE_MAGIC = {
    'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'
};

std::vector<uint8_t> read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    in.seekg(0, std::ios::end); auto n = in.tellg(); in.seekg(0);
    std::vector<uint8_t> data((size_t)n);
    if (!data.empty()) in.read((char*)data.data(), n);
    return data;
}
uint64_t take_u64(const std::vector<uint8_t>& in, size_t& pos) {
    uint64_t v=0; for(int i=0;i<8;i++) v |= (uint64_t)in[pos++]<<(8*i); return v;
}
std::vector<Cipher> deserialize_bundle(const std::vector<uint8_t>& in) {
    size_t pos = BUNDLE_MAGIC.size();
    uint64_t count = take_u64(in, pos);
    std::vector<Cipher> cts;
    for (uint64_t i=0;i<count;i++) {
        uint64_t n = take_u64(in, pos);
        cts.push_back(pvac_ser::deserialize_cipher(in.data()+pos,(size_t)n));
        pos += (size_t)n;
    }
    return cts;
}

// Tonelli-Shanks for p = 2^127 - 1 ≡ 3 mod 4: sqrt(a) = a^{(p+1)/4}
Fp fp_sqrt(const Fp& a) {
    // (p+1)/4 = 2^125
    Fp r = a;
    // a^(2^125) via 125 squarings? Wait a^{(p+1)/4} = a^{2^{125}}
    // Actually for p=2^127-1, (p+1)/4 = 2^{125}
    // x = a^{2^{125}} means square 125 times starting from a? No:
    // a^{2^{125}} = square(a) 125 times starting from a: a, a^2, a^4, ..., a^{2^{125}}
    for (int i = 0; i < 125; i++) r = fp_mul(r, r);
    // check
    if (!(fp_mul(r,r).lo == a.lo && fp_mul(r,r).hi == a.hi)) {
        // try - might need the other formula - for p≡3 mod 4, sqrt = a^{(p+1)/4}
        // (p+1)/4 = (2^127-1+1)/4 = 2^127/4 = 2^125. Yes.
        // Verify: r^2 should equal a if quadratic residue
        Fp check = fp_mul(r, r);
        if (check.lo != a.lo || check.hi != a.hi) {
            return fp_from_u64(0); // not a residue or error
        }
    }
    return r;
}

Fp public_layer(const PubKey& pk, const Cipher& c, uint32_t lid) {
    Fp acc = (lid==0 && !c.c0.empty()) ? c.c0[0] : fp_from_u64(0);
    for (const auto& e : c.E) {
        if (e.layer_id != lid) continue;
        Fp term = fp_mul(e.w[0], pk.powg_B[e.idx]);
        acc = sgn_val(e.ch)>0 ? fp_add(acc, term) : fp_sub(acc, term);
    }
    return acc;
}

int main(int argc, char** argv) {
    std::string dir = argc>1?argv[1]:"../hfhe-challenge";
    auto pk_blob = read_file(dir+"/pk.bin");
    auto pk = pvac_ser::deserialize_pubkey(pk_blob.data(), pk_blob.size());
    auto cts = deserialize_bundle(read_file(dir+"/secret.ct"));

    int total_pairs=0, same_idx_opp=0, r2_hits=0;

    for (size_t ci=0; ci<cts.size(); ++ci) {
        const auto& ct = cts[ci];
        for (uint32_t lid=0; lid<ct.L.size(); ++lid) {
            std::vector<size_t> edges;
            for (size_t i=0;i<ct.E.size();i++) if (ct.E[i].layer_id==lid) edges.push_back(i);

            // pair all opposite-sign edges
            for (size_t i=0;i<edges.size();i++) {
                for (size_t j=i+1;j<edges.size();j++) {
                    const Edge& e1 = ct.E[edges[i]];
                    const Edge& e2 = ct.E[edges[j]];
                    if (e1.ch == e2.ch) continue;
                    ++total_pairs;

                    Fp g1 = pk.powg_B[e1.idx];
                    Fp g2 = pk.powg_B[e2.idx];
                    Fp t1 = fp_mul(e1.w[0], g1); if (sgn_val(e1.ch)<0) t1 = fp_neg(t1);
                    Fp t2 = fp_mul(e2.w[0], g2); if (sgn_val(e2.ch)<0) t2 = fp_neg(t2);
                    Fp cand = fp_add(t1, t2);
                    Fp cand_neg = fp_neg(cand);

                    if (e1.idx == e2.idx) {
                        ++same_idx_opp;
                        // cand = (s1*w1 + s2*w2) * g = delta_w * g
                        // if |w1|+|w2| related to R^2...
                        std::cout << "ct["<<ci<<"] L"<<lid<<" same-idx="<<e1.idx
                                  <<" w1=("<<std::hex<<e1.w[0].lo<<","<<e1.w[0].hi
                                  <<") w2=("<<e2.w[0].lo<<","<<e2.w[0].hi<<std::dec<<")\n";
                        // recover potential R2 = cand * g_inv
                        Fp R2cand = fp_mul(cand, fp_inv(g1));
                        Fp R2neg = fp_neg(R2cand);
                        // try sqrt
                        Fp r = fp_sqrt(R2cand);
                        if (r.lo || r.hi) {
                            Fp N = public_layer(pk, ct, lid);
                            Fp v1 = fp_mul(N, fp_inv(r));
                            Fp v2 = fp_mul(N, fp_inv(fp_neg(r)));
                            std::cout << "  R2 residue! possible v=("<<std::hex<<v1.lo<<","<<v1.hi
                                      <<") or ("<<v2.lo<<","<<v2.hi<<std::dec<<")\n";
                            uint8_t b[15];
                            unpack_fp_to_15_bytes(v1, b);
                            std::cout << "  v1 bytes: ";
                            for(int k=0;k<15;k++){ char c=b[k]; std::cout<<(c>=32&&c<127?c:'.'); }
                            std::cout << "\n";
                            unpack_fp_to_15_bytes(v2, b);
                            std::cout << "  v2 bytes: ";
                            for(int k=0;k<15;k++){ char c=b[k]; std::cout<<(c>=32&&c<127?c:'.'); }
                            std::cout << "\n";
                            ++r2_hits;
                        }
                        r = fp_sqrt(R2neg);
                        if (r.lo || r.hi) {
                            std::cout << "  R2neg residue\n";
                            ++r2_hits;
                        }
                    }
                }
            }
        }
    }
    std::cout << "total opposite pairs="<<total_pairs<<" same_idx_opp="<<same_idx_opp<<" r2_hits="<<r2_hits<<"\n";
    return 0;
}
