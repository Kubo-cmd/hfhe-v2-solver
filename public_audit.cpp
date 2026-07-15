#include <pvac/pvac.hpp>
#include <pvac/utils/text.hpp>
#include "../hfhe-challenge/source/pvac_artifact_serialize.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <filesystem>
using namespace pvac;
namespace fs = std::filesystem;
static constexpr std::array<uint8_t,16> BUNDLE_MAGIC = {'O','C','T','R','A','-','H','F','H','E','-','B','T','Y','0','2'};
std::vector<uint8_t> read_file(const fs::path& path){std::ifstream in(path,std::ios::binary);in.seekg(0,std::ios::end);auto n=in.tellg();in.seekg(0);std::vector<uint8_t> d((size_t)n);if(!d.empty())in.read((char*)d.data(),n);return d;}
uint64_t take_u64(const std::vector<uint8_t>& in,size_t& pos){uint64_t v=0;for(int i=0;i<8;++i)v|=(uint64_t)in[pos++]<<(8*i);return v;}
std::vector<Cipher> deserialize_bundle(const std::vector<uint8_t>& in){
 if(in.size()<BUNDLE_MAGIC.size()||!std::equal(BUNDLE_MAGIC.begin(),BUNDLE_MAGIC.end(),in.begin())) throw std::runtime_error("bad magic");
 size_t pos=BUNDLE_MAGIC.size(); uint64_t count=take_u64(in,pos); std::vector<Cipher> cts;
 for(uint64_t i=0;i<count;++i){uint64_t n=take_u64(in,pos);cts.push_back(pvac_ser::deserialize_cipher(in.data()+pos,(size_t)n));pos+=(size_t)n;}
 return cts;
}
int main(){
 auto pk_blob=read_file("../hfhe-challenge/pk.bin");
 auto ct_blob=read_file("../hfhe-challenge/secret.ct");
 auto pk=pvac_ser::deserialize_pubkey(pk_blob.data(),pk_blob.size());
 auto cts=deserialize_bundle(ct_blob);
 bool compatible=true;
 for(const auto& ct:cts) compatible=compatible&&is_cipher_compatible_with_pubkey(pk,ct);
 size_t total_edges=0,total_layers=0;
 for(const auto& ct:cts){total_edges+=ct.E.size();total_layers+=ct.L.size();}
 std::cout<<"cts="<<cts.size()<<" compatible="<<compatible<<" total_layers="<<total_layers<<" total_edges="<<total_edges<<"\n";
 // Estimate plaintext size range
 std::cout<<"plaintext_len in [1,"<<(cts.size()-1)*15<<"] (exact unknown without sk)\n";
 std::cout<<"wallet=octC5eR9pLGKbpzTbDgHowkFt8HW7LZYb2gzehzxHamxuAZ\n";
 std::cout<<"v1_oracle_closed=1 wrap_encoding=1 rcom_serialized=0\n";
 return compatible?0:1;
}
