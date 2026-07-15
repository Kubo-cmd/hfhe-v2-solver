#include <pvac/pvac.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
using namespace pvac;

static constexpr std::array<uint8_t,16> MAGIC = {'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'};
std::vector<uint8_t> readf(const char* p){std::ifstream i(p,std::ios::binary);i.seekg(0,std::ios::end);auto n=i.tellg();i.seekg(0);std::vector<uint8_t> d(n);i.read((char*)d.data(),n);return d;}
uint64_t u64(const std::vector<uint8_t>&in,size_t&p){uint64_t v=0;for(int i=0;i<8;i++)v|=(uint64_t)in[p++]<<(8*i);return v;}
std::vector<Cipher> load_cts(const std::vector<uint8_t>&in){
 size_t p=MAGIC.size(); uint64_t c=u64(in,p); std::vector<Cipher> cts;
 for(uint64_t i=0;i<c;i++){uint64_t n=u64(in,p);cts.push_back(pvac_ser::deserialize_cipher(in.data()+p,n));p+=n;} return cts;}

Fp public_layer(const PubKey& pk,const Cipher& c,uint32_t lid){
 Fp acc=(lid==0&&!c.c0.empty())?c.c0[0]:fp_from_u64(0);
 for(const auto&e:c.E){if(e.layer_id!=lid)continue;Fp t=fp_mul(e.w[0],pk.powg_B[e.idx]);acc=sgn_val(e.ch)>0?fp_add(acc,t):fp_sub(acc,t);} return acc;}

int main(){
 auto pk=pvac_ser::deserialize_pubkey(readf("../hfhe-challenge/pk.bin").data(),readf("../hfhe-challenge/pk.bin").size());
 // fix double read
 auto pkb=readf("../hfhe-challenge/pk.bin"); pk=pvac_ser::deserialize_pubkey(pkb.data(),pkb.size());
 auto cts=load_cts(readf("../hfhe-challenge/secret.ct"));

 // Test if PC = R_inv * G with rho=0 for guessed structure
 // For each layer, PC should be pedersen(Rinv, rho). If rho=0, PC = Rinv*G.
 // We can't extract discrete log, but we can check if PC equals pedersen(N_inv, 0) which would mean R=N, v=1
 // or other small v: if v known, R = N/v, check PC == pedersen(Rinv, 0)

 int rho0_hits=0;
 for(size_t ci=0;ci<cts.size();++ci){
  const auto& ct=cts[ci];
  for(uint32_t lid=0;lid<ct.L.size();++lid){
   if(ct.L[lid].rule!=RRule::BASE||ct.L[lid].PC.empty()) continue;
   Fp N=public_layer(pk,ct,lid);
   // try small integer plaintexts for this layer alone (only works if not wrapped properly)
   for(uint64_t v=1;v<=400;v++){
    Fp R=fp_mul(N,fp_inv(fp_from_u64(v)));
    Fp Rinv=fp_inv(R);
    Scalar sc=sc_from_fp_signed(Rinv);
    auto pc=pedersen_commit(sc, sc_zero());
    if(std::equal(pc.begin(),pc.end(),ct.L[lid].PC[0].begin())){
     std::cout<<"HIT rho=0 ct"<<ci<<" L"<<lid<<" v="<<v<<"\n";
     ++rho0_hits;
    }
   }
   // also try v = N (R=1)
   {
    Fp Rinv=fp_inv(N); // if R=N, v=1 already checked; if R=1, Rinv=1, v=N
    Scalar sc=sc_from_fp_signed(fp_from_u64(1));
    auto pc=pedersen_commit(sc, sc_zero());
    if(std::equal(pc.begin(),pc.end(),ct.L[lid].PC[0].begin())){
     std::cout<<"HIT R=1 rho=0 ct"<<ci<<" L"<<lid<<"\n";
     ++rho0_hits;
    }
   }
  }
 }
 std::cout<<"rho0_hits="<<rho0_hits<<"\n";
 return 0;
}
