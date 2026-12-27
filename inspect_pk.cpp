#include <pvac/pvac.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
using namespace pvac;

int main() {
    std::ifstream in("../hfhe-challenge/pk.bin", std::ios::binary);
    in.seekg(0,std::ios::end); auto n=in.tellg(); in.seekg(0);
    std::vector<uint8_t> data(n);
    in.read((char*)data.data(), n);
    auto pk = pvac_ser::deserialize_pubkey(data.data(), data.size());
    std::cout << "B=" << pk.prm.B << "\n"
              << "m_bits=" << pk.prm.m_bits << "\n"
              << "n_bits=" << pk.prm.n_bits << "\n"
              << "h_col_wt=" << pk.prm.h_col_wt << "\n"
              << "x_col_wt=" << pk.prm.x_col_wt << "\n"
              << "err_wt=" << pk.prm.err_wt << "\n"
              << "noise_entropy_bits=" << pk.prm.noise_entropy_bits << "\n"
              << "tuple2_fraction=" << pk.prm.tuple2_fraction << "\n"
              << "depth_slope_bits=" << pk.prm.depth_slope_bits << " // FHE noise-growth slope per depth (bits, not math slope)\n"
              << "edge_budget=" << pk.prm.edge_budget << "\n"
              << "lpn_n=" << pk.prm.lpn_n << "\n"
              << "lpn_t=" << pk.prm.lpn_t << "\n"
              << "lpn_tau=" << pk.prm.lpn_tau_num << "/" << pk.prm.lpn_tau_den << "\n"
              << "H.size=" << pk.H.size() << "\n"
              << "powg.size=" << pk.powg_B.size() << "\n"
              << "canon_tag=" << std::hex << pk.canon_tag << std::dec << "\n";
    // sample H column weights
    long total_wt=0; int minw=1e9,maxw=0;
    for (int i=0;i<std::min(100,(int)pk.H.size());i++) {
        int w = pk.H[i].popcnt();
        total_wt+=w; minw=std::min(minw,w); maxw=std::max(maxw,w);
    }
    std::cout << "H wt sample(100): avg=" << (total_wt/100.0) << " min="<<minw<<" max="<<maxw<<"\n";
    // check powg structure: powg[i] = g^i
    bool ok=true;
    Fp acc = fp_from_u64(1);
    Fp g = pk.powg_B[1];
    for (int i=0;i<pk.prm.B;i++) {
        if (pk.powg_B[i].lo!=acc.lo || pk.powg_B[i].hi!=acc.hi) { ok=false; break; }
        acc = fp_mul(acc, g);
    }
    std::cout << "powg_powers_ok=" << ok << " final_is_1=" << (acc.lo==1&&acc.hi==0) << "\n";
    return 0;
}
