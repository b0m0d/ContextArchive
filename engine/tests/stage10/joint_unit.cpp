// Isolated module test; uses no file-system APIs. Canonical tables expected byte-for-byte.
#include "../../src/joint_directory_stage10.hpp"
#include <iostream>
using namespace ac;
int main(){
    std::vector<ArchiveEntry> es={{"root",EntryType::Directory,0,123,0,0,0},
    {"root/2019/a",EntryType::File,300,UINT64_MAX,3,1,54},
    {"root/2020/a",EntryType::File,0,0,0,0,0},
    {"root/\xe6\x95\xb0\xe6\x8d\xae",EntryType::File,UINT64_MAX,1798270000000ULL,UINT32_MAX,1,0}};
    Bytes g={7,8,9},c={1,2,3,0},m,idx;
    joint_directory::fixed(m,es.size(),4);joint_directory::fixed(idx,1,4);joint_directory::fixed(idx,es.size(),4);
    for(auto&e:es){
        joint_directory::fixed(m,e.path.size(),2);m.insert(m.end(),e.path.begin(),e.path.end());
        joint_directory::fixed(m,static_cast<uint8_t>(e.type),1);joint_directory::fixed(m,0,1);
        joint_directory::fixed(m,e.size,8);joint_directory::fixed(m,e.mtime_ms,8);
        joint_directory::fixed(m,e.first_chunk,4);joint_directory::fixed(m,e.chunk_count,4);joint_directory::fixed(m,e.solid_offset,8);
        joint_directory::fixed(idx,e.first_chunk,4);joint_directory::fixed(idx,e.chunk_count,4);
    }
    auto raw=joint_directory::encode(es,g,c);auto tables=joint_directory::decode(raw,es.size());
    if(tables[0]!=m || tables[1]!=g || tables[2]!=c || tables[3]!=idx)return 2;
    unsigned invalid=0;
    auto reject=[&](const Bytes& bad,unsigned n){try{(void)joint_directory::decode(bad,n);}catch(const ac::Error&){++invalid;return;}throw std::logic_error("bad record accepted");};
    reject(raw,0);reject(raw,1+joint_directory::max_entries);reject({128,0},1);
    reject({0,0,1,0,0,0,0,0,0,0},1);reject({0,0,0,20},1);reject({255,255,255,255,255,255,255,255,255,2},1);
    for(size_t i=0;i<raw.size();++i)reject(Bytes(raw.begin(),raw.begin()+i),es.size());
    std::cout<<"canonical sections=4 tested_entries="<<es.size()<<" invalid_rejected="<<invalid<<"\n";
}
