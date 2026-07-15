#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <filesystem>
#include <iomanip>
#include <map>

using namespace pvac;
namespace fs = std::filesystem;

static constexpr std::array<uint8_t,16> BUNDLE_MAGIC = {
    'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'
};

std::vector<uint8_t> read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path.string());
    in.seekg(0, std::ios::end);
    auto n = in.tellg();
    in.seekg(0);
    std::vector<uint8_t> data((size_t)n);
    if (!data.empty()) in.read((char*)data.data(), n);
    return data;
}

uint64_t take_u64(const std::vector<uint8_t>& in, size_t& pos) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)in[pos++] << (8*i);
    return v;
}

std::vector<Cipher> deserialize_bundle(const std::vector<uint8_t>& in) {
    if (in.size() < BUNDLE_MAGIC.size() ||
        !std::equal(BUNDLE_MAGIC.begin(), BUNDLE_MAGIC.end(), in.begin()))
        throw std::runtime_error("bad secret.ct magic");
    size_t pos = BUNDLE_MAGIC.size();
    uint64_t count = take_u64(in, pos);
    std::vector<Cipher> cts;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t n = take_u64(in, pos);
        cts.push_back(pvac_ser::deserialize_cipher(in.data()+pos, (size_t)n));
        pos += (size_t)n;
    }
    if (pos != in.size()) throw std::runtime_error("trailing");
    return cts;
}

Fp public_layer(const PubKey& pk, const Cipher& c, uint32_t layer_id) {
    Fp acc = (layer_id == 0 && !c.c0.empty()) ? c.c0[0] : fp_from_u64(0);
    for (const auto& e : c.E) {
        if (e.layer_id != layer_id) continue;
        Fp term = fp_mul(e.w[0], pk.powg_B[e.idx]);
        acc = sgn_val(e.ch) > 0 ? fp_add(acc, term) : fp_sub(acc, term);
    }
    return acc;
}

int main(int argc, char** argv) {
    std::string dir = argc > 1 ? argv[1] : "../hfhe-challenge";
    auto pk = pvac_ser::deserialize_pubkey(read_file(dir + "/pk.bin").data(),
                                           read_file(dir + "/pk.bin").size());
    // re-read once
    auto pk_blob = read_file(dir + "/pk.bin");
    pk = pvac_ser::deserialize_pubkey(pk_blob.data(), pk_blob.size());
    auto cts = deserialize_bundle(read_file(dir + "/secret.ct"));

    std::cout << "pk B=" << pk.prm.B
              << " m=" << pk.prm.m_bits
              << " n=" << pk.prm.n_bits
              << " noise=" << pk.prm.noise_entropy_bits
              << " Hcols=" << pk.H.size()
              << " powg=" << pk.powg_B.size()
              << " canon=" << std::hex << pk.canon_tag << std::dec << "\n";
    std::cout << "cipher_count=" << cts.size() << "\n";

    for (size_t i = 0; i < cts.size(); ++i) {
        const auto& c = cts[i];
        std::cout << "\nct[" << i << "] slots=" << c.slots
                  << " layers=" << c.L.size()
                  << " edges=" << c.E.size()
                  << " c0=" << (c.c0.empty() ? "empty" : "present") << "\n";
        for (size_t li = 0; li < c.L.size(); ++li) {
            const auto& L = c.L[li];
            std::cout << "  L[" << li << "] rule=" << (L.rule==RRule::BASE?"BASE":"PROD")
                      << " PC=" << L.PC.size();
            if (L.rule == RRule::BASE) {
                std::cout << " ztag=" << std::hex << L.seed.ztag
                          << " nonce=" << L.seed.nonce.lo << "," << L.seed.nonce.hi << std::dec;
            } else {
                std::cout << " pa=" << L.pa << " pb=" << L.pb;
            }
            std::cout << "\n";
            if (L.rule == RRule::BASE) {
                Fp N = public_layer(pk, c, (uint32_t)li);
                std::cout << "    N= (" << std::hex << N.lo << "," << N.hi << std::dec << ")"
                          << " zero=" << (N.lo==0 && N.hi==0) << "\n";
            }
        }
        // edge layer histogram
        std::map<uint32_t,int> hist;
        for (const auto& e : c.E) hist[e.layer_id]++;
        std::cout << "  edges_per_layer:";
        for (auto& [lid,cnt] : hist) std::cout << " " << lid << ":" << cnt;
        std::cout << "\n";
        std::cout << "  compatible=" << is_cipher_compatible_with_pubkey(pk, c) << "\n";
    }
    return 0;
}
