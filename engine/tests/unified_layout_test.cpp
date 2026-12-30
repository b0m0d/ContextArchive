#include "../src/unified_layout.hpp"
#include <iostream>
#include <random>
#include <stdexcept>
namespace ul=ac::unified_layout;
using ac::Bytes;using ac::ByteView;using ac::fs::path;
static void need(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
static void write(const path& p,ByteView b){
    std::ofstream out(p,std::ios::binary);
    out.write(reinterpret_cast<const char*>(b.data()),b.size());
    need(bool(out),"fixture write");
}
static uint32_t zipcrc(ByteView b){
    uint32_t v=~0u;
    for(auto x:b){v^=x;for(int j=0;j<8;++j)v=(v>>1)^((v&1)?0xedb88320u:0u);}
    return ~v;
}
static void text(Bytes& b,std::string_view s){b.insert(b.end(),s.begin(),s.end());}
static Bytes zip(const std::vector<std::pair<std::string,Bytes>>& members){
    Bytes b,cd;
    for(const auto& [name,raw]:members){
        uint32_t offset=uint32_t(b.size()),crc=zipcrc(raw),n=uint32_t(raw.size());
        ac::put_u32(b,0x04034b50);ac::put_u16(b,20);
        for(unsigned j=0;j<4;++j)ac::put_u16(b,0);
        ac::put_u32(b,crc);ac::put_u32(b,n);ac::put_u32(b,n);
        ac::put_u16(b,uint16_t(name.size()));ac::put_u16(b,0);
        text(b,name);b.insert(b.end(),raw.begin(),raw.end());
        ac::put_u32(cd,0x02014b50);ac::put_u16(cd,20);ac::put_u16(cd,20);
        for(unsigned j=0;j<4;++j)ac::put_u16(cd,0);
        ac::put_u32(cd,crc);ac::put_u32(cd,n);ac::put_u32(cd,n);
        ac::put_u16(cd,uint16_t(name.size()));
        for(unsigned j=0;j<4;++j)ac::put_u16(cd,0);
        ac::put_u32(cd,0);ac::put_u32(cd,offset);text(cd,name);
    }
    uint32_t off=uint32_t(b.size());
    b.insert(b.end(),cd.begin(),cd.end());
    ac::put_u32(b,0x06054b50);ac::put_u16(b,0);ac::put_u16(b,0);
    ac::put_u16(b,uint16_t(members.size()));ac::put_u16(b,uint16_t(members.size()));
    ac::put_u32(b,uint32_t(cd.size()));ac::put_u32(b,off);ac::put_u16(b,0);
    return b;
}
static void verify(const ul::Layout& l,const std::vector<ul::Input>& in,
                   const std::vector<Bytes>& original){
    std::vector<Bytes> objects;
    for(uint32_t j=0;j<l.objects.size();++j)
        objects.push_back(ul::materialize(l,j,in));
    for(uint32_t i=0;i<original.size();++i){
        Bytes recovered;
        for(const auto& s:l.recipes[i]){
            auto& obj=objects[s.object];
            recovered.insert(recovered.end(),obj.begin()+s.offset,obj.begin()+s.offset+s.length);
        }
        need(recovered==original[i],"unified layout bytes differ");
        need(ul::file_crc(in[i])==ac::crc32c(original[i]),"source CRC differs");
    }
}
int main(int argc,char** argv){
    try{
        if(argc!=2)throw std::runtime_error("fresh fixture directory required");
        path root=argv[1];
        std::error_code ec;
        need(ac::fs::create_directory(root,ec),"fixture directory must be fresh");
        std::mt19937 g(9187);
        Bytes a(16384),b(12288),noise(8192);
        for(auto& x:a)x=uint8_t(g());for(auto& x:b)x=uint8_t(g());for(auto& x:noise)x=uint8_t(g());
        Bytes collision=noise;collision[1000]^=0x5b;
        const auto z1=zip({{"abc",a},{"xyz",b}});
        const auto z2=zip({{"new-name",b},{"different",a}});
        const std::vector<Bytes> original{z1,z2,noise,collision,noise,{}};
        std::vector<ul::Input> in;
        for(size_t i=0;i<original.size();++i){
            auto p=root/(std::to_string(i)+".opaque");write(p,original[i]);
            in.push_back({p,original[i].size(),false});
        }
        ul::Config cfg;cfg.object_bytes=1u<<20;
        auto plans=ul::enumerate(in,cfg);
        need(!plans.layouts.empty()&&plans.layouts.front().name=="independent","no fallback");
        bool structured=false,shared=false;
        for(const auto& l:plans.layouts){
            need(l.feasible,"feasible layout set");
            verify(l,in,original);
            if(l.name=="shared-structured"){
                structured=true;
                need(l.recognized_containers==2,"zip boundaries not recognized");
                need(l.verified_matches>=3,"missing exact aliases");
                need(l.shared_bytes==a.size()+b.size()+noise.size(),"false shared exact match");
            }
            if(l.name=="shared"){shared=true;need(l.shared_bytes==noise.size(),"sample collision accepted");}
        }
        need(structured&&shared,"shared families not generated");
        // Count-boundary coverage without creating thousands of source files:
        // directory entries carry no bytes; same six actual inputs are retained.
        for(size_t count:{4095,4096,4097}){
            auto larger=in;while(larger.size()<count)larger.push_back({{},0,true});
            auto p=ul::enumerate(larger,cfg);
            bool found=false;
            for(const auto& l:p.layouts){verify(l,larger,original);found|=l.name=="shared-structured";}
            need(found,"file count switched off candidate family");
        }
        // Budget exhaustion still produces every file in the valid incumbent
        // and explains omitted optional work, not a different profile route.
        auto tight=cfg;tight.discovery_deadline=std::chrono::steady_clock::now();
        const auto restricted=ul::enumerate(in,tight);
        need(restricted.layouts.size()==1,"only feasible fallback under exhausted budget");
        // Registry can add new families; each must remain represented by a
        // measured/equivalent or reasoned budget refusal, not a count cliff.
        for(const std::string_view family: {"independent","solid","similarity","shared",
                                             "shared-structured","shared-isolated"}){
            const std::string prefix=std::string(family)+":";
            const auto record=std::find_if(restricted.diagnostics.begin(),restricted.diagnostics.end(),
                [&](const auto& line){return line.starts_with(prefix);});
            need(record!=restricted.diagnostics.end(),"missing family budget diagnostic");
            if(family!="independent")
                need(record->find("budget")!=std::string::npos,"missing explicit budget reason");
        }
        verify(restricted.layouts.front(),in,original);
        std::cout<<"unified layout coverage OK; plans="<<plans.layouts.size()
                 <<" semantic/collision/threshold/budget checks passed\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
