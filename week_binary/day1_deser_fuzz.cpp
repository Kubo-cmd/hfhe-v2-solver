// Aggressive public deserialize fuzz under ASAN/UBSAN
// Build from hfhe-v2-solver:
// clang++ -std=c++17 -O1 -g -fsanitize=address,undefined -mcpu=apple-m2 \
//   -I../pvac_hfhe_cpp/include day1_deser_fuzz.cpp -o day1_deser_fuzz
#include <pvac/pvac.hpp>
#include "../public_artifacts/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <cstring>
#include <string>

using namespace pvac;

static std::vector<uint8_t> readf(const char* p) {
    std::ifstream i(p, std::ios::binary);
    i.seekg(0, std::ios::end);
    auto n = i.tellg(); i.seekg(0);
    std::vector<uint8_t> d((size_t)n);
    if (!d.empty()) i.read((char*)d.data(), n);
    return d;
}

static uint64_t rnd() { return csprng_u64(); }

int main() {
    auto ctb = readf("public_artifacts/secret.ct");
    if (ctb.size() < 40) {
        std::cerr << "ct too small\n";
        return 1;
    }
    // extract first cipher blob
    size_t pos = 16;
    auto u64 = [&]() {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= (uint64_t)ctb[pos++] << (8 * i);
        return v;
    };
    uint64_t count = u64();
    uint64_t n0 = u64();
    if (n0 == 0 || pos + n0 > ctb.size()) {
        std::cerr << "bad first cipher\n";
        return 1;
    }
    std::vector<uint8_t> base(ctb.begin() + pos, ctb.begin() + pos + n0);
    std::cout << "base_cipher_len=" << base.size() << " count=" << count << "\n";

    // sanity
    try {
        auto c = pvac_ser::deserialize_cipher(base.data(), base.size());
        std::cout << "clean_parse layers=" << c.L.size() << " edges=" << c.E.size() << "\n";
    } catch (const std::exception& e) {
        std::cerr << "clean parse fail: " << e.what() << "\n";
        return 2;
    }

    int ok = 0, rej = 0;
    const int N = 5000;
    for (int i = 0; i < N; ++i) {
        auto mut = base;
        int mode = (int)(rnd() % 6);
        if (mode == 0) {
            // flip random byte
            size_t off = rnd() % mut.size();
            mut[off] ^= (uint8_t)(1 + (rnd() & 0x7f));
        } else if (mode == 1) {
            // truncate
            size_t cut = 1 + (rnd() % (mut.size() - 1));
            mut.resize(cut);
        } else if (mode == 2) {
            // append junk
            size_t extra = 1 + (rnd() % 64);
            for (size_t j = 0; j < extra; ++j) mut.push_back((uint8_t)rnd());
        } else if (mode == 3) {
            // corrupt header magic/version if present
            if (mut.size() > 6) {
                mut[0] ^= 1;
                mut[4] ^= 0xFF;
            }
        } else if (mode == 4) {
            // blast length-like u64 regions near start
            if (mut.size() > 40) {
                size_t off = 6 + (rnd() % 24);
                for (int k = 0; k < 8 && off + k < mut.size(); ++k)
                    mut[off + k] = (uint8_t)rnd();
            }
        } else {
            // multi-byte scramble
            for (int t = 0; t < 8; ++t) {
                size_t off = rnd() % mut.size();
                mut[off] = (uint8_t)rnd();
            }
        }
        try {
            auto c = pvac_ser::deserialize_cipher(mut.data(), mut.size());
            (void)c;
            ok++;
        } catch (...) {
            rej++;
        }
    }
    std::cout << "fuzz N=" << N << " accepted=" << ok << " rejected=" << rej << "\n";
    std::cout << "PASS no sanitizer abort\n";
    return 0;
}
