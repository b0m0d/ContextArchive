#include "../src/backend_port_limits.hpp"
#include "../src/dynamic_residual_search.hpp"
#include <iostream>
#include <stdexcept>
using namespace ac::dynamic;
int main(){
 auto require=[](bool ok){if(!ok)throw std::runtime_error("assertion");};
 constexpr size_t M=1u<<20;
 for(auto m:{8u,16u,32u,64u,128u})for(int delta:{-1,0,1}){
    const auto n=size_t(uint64_t(m)*M+delta);
    require(floor_cm_allowed(n)==(n<=32*M));
    require(floor_chunk_cm_allowed(n)==(n>32*M&&n<=128*M));
    require(generic_block_search_allowed(n)==(n<=128*M));
    require(large_lzma_dict(n)==(n>16*M));
    require(large_graph_budget(n)==(n>32*M));
    require(backend_port_limit("cm.v1",n).empty()==(n<=8*M));
    require(backend_port_limit("bwt.v1->zstd.v1",n).empty()==(n<=16*M));
    require(backend_port_limit("cm.v2",n).empty()==(n<=64*M));
    require(backend_port_limit("cmchunk.v1",n).empty()==(n<=128*M));
 }
 require(backend_port_limit("cm.v1",8*M).empty());
 require(backend_port_limit("cm.v1",8*M+1)=="full_cm_work_cap");
 require(backend_port_limit("bwt.v1->zstd.v1",16*M).empty());
 require(backend_port_limit("bwt.v1->zstd.v1",16*M+1)=="full_bwt_work_cap");
 const std::string split="in:split:a+b|a:cm.v1:c|b:store.v1:d|c+d:join:out";
 require(backend_port_limit(split,16*M).empty());
 require(backend_port_limit(split,16*M+1)=="full_cm_work_cap");
 const std::string xml="in:xmlports1:a+b+c|a:cm.v1:d|b:store.v1:e|c:store.v1:f|d+e+f:join:out";
 require(backend_port_limit(xml,32*M)=="full_cm_work_cap");
 require(backend_port_limit(xml,32*M,{{{"xmlports1",3},{2*M,16*M,14*M}}}).empty());
 const std::string pooled="in:xmlports1:a+b+c|a+b:join:d|d:cm.v1:e|c:store.v1:f|e+f:join:out";
 require(backend_port_limit(pooled,32*M,{{{"xmlports1",3},{2*M,6*M,24*M}}}).empty());
 require(backend_port_limit(pooled,32*M,{{{"xmlports1",3},{2*M,6*M+1,24*M}}})=="full_cm_work_cap");
 require(topology_class("in:zstd.v1:out")==0);
 require(topology_class("in:bwt.v1->zstd.v1:out")==1);
 require(topology_class("in:bwt.v1->mtf.v1->zstd.v1:out")==2);
 require(topology_class(split)==3);
 require(topology_key("in:bwt.v1->zstd.v1(level=3):out")==topology_key("in:bwt.v1->cm.v1:out"));
 require(topology_key("in:bwt.v1->zstd.v1(level=3):out")!=topology_key("in:bwt.v1->mtf.v1->zstd.v1:out"));
 std::cout<<"backend port bounds and topology classes passed\n";
}

