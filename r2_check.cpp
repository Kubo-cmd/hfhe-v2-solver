#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include <iostream>
using namespace pvac;

int main() {
    Params prm; prm.noise_entropy_bits=128;
    PubKey pk; SecKey sk; keygen(prm,pk,sk);
    auto cts = enc_text(pk, sk, "hello private key!!");
    int hits=0, pairs=0;
    for (size_t ci=0;ci<cts.size();++ci) {
        const auto& ct=cts[ci];
        std::vector<uint8_t> st(ct.L.size(),0);
        std::vector<std::vector<Fp>> cache(ct.L.size());
        for (uint32_t lid=0;lid<ct.L.size();++lid) {
            Fp R = layer_R_cached(pk,sk,ct,lid,st,cache)[0];
            Fp R2 = fp_mul(R,R);
            std::vector<size_t> edges;
            for (size_t i=0;i<ct.E.size();i++) if(ct.E[i].layer_id==lid) edges.push_back(i);
            for (size_t i=0;i<edges.size();i++) for (size_t j=i+1;j<edges.size();j++) {
                const Edge& e1=ct.E[edges[i]], &e2=ct.E[edges[j]];
                if (e1.ch==e2.ch) continue;
                ++pairs;
                Fp t1=fp_mul(e1.w[0], pk.powg_B[e1.idx]); if(sgn_val(e1.ch)<0) t1=fp_neg(t1);
                Fp t2=fp_mul(e2.w[0], pk.powg_B[e2.idx]); if(sgn_val(e2.ch)<0) t2=fp_neg(t2);
                Fp cand=fp_add(t1,t2);
                if ((cand.lo==R2.lo && cand.hi==R2.hi) || (fp_neg(cand).lo==R2.lo && fp_neg(cand).hi==R2.hi)) {
                    ++hits;
                    std::cout<<"HIT ct"<<ci<<" L"<<lid<<" idx "<<e1.idx<<","<<e2.idx<<"\n";
                }
                // also check if (w1-w2) for same idx equals R2
                if (e1.idx==e2.idx) {
                    Fp dw = sgn_val(e1.ch)>0?e1.w[0]:fp_neg(e1.w[0]);
                    dw = fp_add(dw, sgn_val(e2.ch)>0?e2.w[0]:fp_neg(e2.w[0]));
                    if ((dw.lo==R2.lo&&dw.hi==R2.hi)||(fp_neg(dw).lo==R2.lo&&fp_neg(dw).hi==R2.hi)) {
                        std::cout<<"HIT sameidx-w ct"<<ci<<" L"<<lid<<"\n";
                        ++hits;
                    }
                    if ((dw.lo==R.lo&&dw.hi==R.hi)||(fp_neg(dw).lo==R.lo&&fp_neg(dw).hi==R.hi)) {
                        std::cout<<"HIT sameidx-R ct"<<ci<<" L"<<lid<<"\n";
                        ++hits;
                    }
                }
            }
        }
    }
    std::cout<<"pairs="<<pairs<<" hits="<<hits<<"\n";
    return 0;
}
