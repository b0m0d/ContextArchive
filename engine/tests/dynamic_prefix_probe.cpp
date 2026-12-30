// Development helper: actual native transforms on a bounded sample prefix.
// Every written residual is round-tripped by its exact chain. The caller
// verifies its SHA. Inputs are ASCII temporary basenames.
#include "ac/registry.hpp"
#include "ac/pipeline.hpp"
#include "ac/hash.hpp"
#include <fstream>
#include <iostream>
#include <map>
#include <iterator>
#include <limits>
#include <filesystem>
using namespace ac;
int main(int argc,char** argv){
    if(argc!=3)return 2;
    register_builtin_codecs();
    std::ifstream in(argv[1],std::ios::binary),list(argv[2]);
    if(!in||!list)return 2;
    Bytes source((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());
    if(source.size()>(24u<<10)||source.empty())return 2;
    struct State{Bytes data;std::vector<Bytes> meta;};
    std::map<std::string,State> cache;cache.emplace("",State{source,{}});
    size_t retained=source.size();
    std::string line;unsigned count=0;
    while(std::getline(list,line)&&count++<1024){
        auto tab=line.find('\t');if(tab==line.npos)return 2;
        auto id=line.substr(0,tab),text=line.substr(tab+1);
        if(id.empty()||id.size()>12||id.find_first_not_of("0123456789")!=id.npos)return 2;
        if(!text.empty()&&text.back()=='\r')text.pop_back();
        try{
            State current{source,{}};GraphChain chain;
            if(text!="-"){
                chain=parse_chain(text);validate_chain(chain);
                if(chain.size()>5)fail("teacher prefix depth");
                std::string key;
                for(auto& node:chain){
                    if(node.codec=="dag.v1"||node.params.get("dict","").starts_with("@d"))fail("non-independent prefix");
                    auto d=CodecRegistry::instance().require(node.codec).describe();
                    if(d.kind!=CodecKind::Transform)fail("not a reversible pretransform");
                    if(!key.empty())key+="->";key+=chain_to_text({node});
                    if(auto it=cache.find(key);it!=cache.end()){current=it->second;continue;}
                    auto y=encode_chain({node},current.data);
                    current.meta.push_back(std::move(y.node_metadata.front()));
                    current.data=std::move(y.data);
                    if(current.data.size()>(1u<<20))fail("bounded sample residual exceeded");
                    size_t bytes=current.data.size();for(auto& m:current.meta)bytes+=m.size();
                    if(bytes<=16u*1024*1024-retained){cache.emplace(key,current);retained+=bytes;}
                }
                auto restored=decode_chain(chain,current.data,current.meta);
                if(restored!=source)fail("sample prefix inverse mismatch");
            }
            std::ofstream f("residual-"+id+".bin",std::ios::binary|std::ios::trunc);
            f.write(reinterpret_cast<const char*>(current.data.data()),current.data.size());
            if(!f)fail("residual output");
            size_t meta=0;for(auto& m:current.meta)meta+=m.size()+4;
            std::cout<<id<<"\tok\t"<<current.data.size()<<"\t"<<meta<<"\t"<<sha256_hex(sha256(current.data))<<"\n";
        }catch(const Error&){std::cout<<id<<"\tinapplicable\n";}
    }
    return 0;
}
