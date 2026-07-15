// Day-1 binary-ish stress: known-sk encrypt/decrypt + fuzzed public deserialize
// Build:
//   clang++ -std=c++17 -O1 -g -fsanitize=address,undefined -mcpu=apple-m2 \
//     -I../../pvac_hfhe_cpp/include day1_san_harness.cpp -o day1_san_harness
#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include "../public_artifacts/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <cstring>
#include <chrono>

using namespace pvac;

static std::vector<uint8_t> readf(const char* p) {
    std::ifstream i(p, std::ios::binary);
    i.seekg(0, std::ios::end);
    auto n = i.tellg(); i.seekg(0);
    std::vector<uint8_t> d((size_t)n);
    if (!d.empty()) i.read((char*)d.data(), n);
    return d;
}

static constexpr std::array<uint8_t,16> MAGIC = {
    'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'
};

int main() {
    std::cout << "day1 sanitizer harness start\n";
    // 1) known-sk roundtrip stress
    Params prm; prm.noise_entropy_bits = 128;
    PubKey pk; SecKey sk; keygen(prm, pk, sk);
    for (int i = 0; i < 50; ++i) {
        std::string msg = "probe-" + std::to_string(i) + "-ABCDEFGHIJKLMNO";
        auto cts = enc_text(pk, sk, msg);
        auto back = dec_text(pk, sk, cts);
        if (back != msg) {
            std::cerr << "ROUNDTRIP FAIL i=" << i << "\n";
            return 2;
        }
        // serialize/deserialize public surface
        for (auto& c : cts) {
            auto blob = pvac_ser::serialize_cipher(c);
            auto d = pvac_ser::deserialize_cipher(blob.data(), blob.size());
            if (d.L.size() != c.L.size() || d.E.size() != c.E.size()) {
                std::cerr << "SERDES shape FAIL\n";
                return 3;
            }
        }
    }
    std::cout << "ok known-sk roundtrip x50 + serdes\n";

    // 2) load challenge secret.ct and parse only (no sk)
    auto ctb = readf("public_artifacts/secret.ct");
    if (ctb.size() < 24 || !std::equal(MAGIC.begin(), MAGIC.end(), ctb.begin())) {
        std::cerr << "bad challenge magic\n";
        return 4;
    }
    size_t pos = 16;
    auto take_u64 = [&]() {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= (uint64_t)ctb[pos++] << (8 * i);
        return v;
    };
    uint64_t count = take_u64();
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t n = take_u64();
        auto c = pvac_ser::deserialize_cipher(ctb.data() + pos, (size_t)n);
        pos += (size_t)n;
        (void)c;
    }
    std::cout << "ok challenge secret.ct parse cts=" << count << "\n";

    // 3) mutated deserialize fuzz (should reject, not crash)
    int rejects = 0, crashes = 0;
    for (int i = 0; i < 200; ++i) {
        auto mut = ctb;
        size_t off = 32 + (csprng_u64() % (mut.size() - 64));
        mut[off] ^= (uint8_t)(1 + (csprng_u64() & 0x7f));
        // try parse first cipher only after re-finding length
        size_t p = 16;
        uint64_t cnt = 0;
        for (int b = 0; b < 8; ++b) cnt |= (uint64_t)mut[p++] << (8 * b);
        if (cnt == 0 || cnt > 1024) { rejects++; continue; }
        uint64_t n = 0;
        for (int b = 0; b < 8; ++b) n |= (uint64_t)mut[p++] << (8 * b);
        if (n == 0 || p + n > mut.size()) { rejects++; continue; }
        try {
            auto c = pvac_ser::deserialize_cipher(mut.data() + p, (size_t)n);
            (void)c;
            // accept rare valid mutations
        } catch (...) {
            rejects++;
        }
    }
    std::cout << "ok mutate fuzz iterations=200 rejects_or_guard=" << rejects
              << " (crashes should be 0 under ASAN)\n";
    std::cout << "day1 harness PASS\n";
    return 0;
}
