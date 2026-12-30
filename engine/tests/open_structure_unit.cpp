#include "../src/dynamic_residual_ops.hpp"
#include "ac/registry.hpp"
#include <fstream>
#include <chrono>
#include <iostream>
#include <iterator>

using namespace ac;
namespace {
Bytes bytes(const std::string& s){return Bytes(s.begin(),s.end());}
void check(bool x){if(!x)throw std::runtime_error("P2 structure assertion");}
template<class F>void rejected(F f){try{f();}catch(const Error&){return;}throw std::runtime_error("invalid structure accepted");}
void verify(const std::string& op,const Bytes& raw,unsigned n){
    auto p=openstruct::split(op,raw,n);check(p.size()==n&&openstruct::restore(op,p)==raw);
    auto m=ac::dynamic::apply({op,n},raw);for(unsigned i=0;i<n;++i)check(p[i]==m.ports[i].bytes);
    auto bad=p;bad[0].clear();rejected([&]{openstruct::restore(op,bad);});
    bad=p;bad.back().push_back(123);rejected([&]{openstruct::restore(op,bad);});
}
void unit(){
    {
        std::string text,js,pages="<mediawiki>\n";
        for(int i=0;i<64;++i){
            text+="Article ARTICLE article: Experimental; other_word repeated.\n";if(i%7==0)text.push_back('\0');
            js+="{\"key\":"+std::to_string(i)+",\"v\":\"same\",\"q\":"+(i%2?std::string("false"):std::string("true"))+"}\n";
            pages+="<page><title>Widget "+std::to_string(i%7)+"</title><text>exact DATA "+std::to_string(i)+"</text></page>\r\n";
        }
        pages+="</mediawiki>";for(auto [op,raw]:std::vector<std::pair<std::string,Bytes>>{{"wordlex1",bytes(text)},{"jsoncolports1",bytes(js)},{"pageports1",bytes(pages)}}){
            verify(op,raw,5);auto bad=openstruct::split(op,raw,5);bad[2].clear();rejected([&]{openstruct::restore(op,bad);});
            if(op=="pageports1"){bad=openstruct::split(op,raw,5);bad[3][1]=bad[3][0];rejected([&]{openstruct::restore(op,bad);});}
        }
        rejected([&]{openstruct::split("jsoncolports1",bytes("{\"a\":2}\n{\"b\":3}\n"),5);});
        rejected([&]{openstruct::split("pageports1",bytes("<page>one only</page>"),5);});
        rejected([&]{openstruct::split("wordlex1",bytes("rare unique"),5);});
        std::cout<<"Stage8: three opened legacy views, exact punctuation/case, JSON lexical types and page permutation/exceptions checked\n";
    }

    {
        uint32_t prng=17681;auto random_byte=[&](){prng=1664525u*prng+1013904223u;return uint8_t(prng>>24);};
        Bytes noise(24000);for(auto& a:noise)a=random_byte();check(!recordview::detect(noise).period);
        rejected([&]{openstruct::split("binrecords1",noise,5);});
        for(unsigned period:{5u,11u,19u})for(unsigned offset:{0u,3u}){
            Bytes raw(offset,0xe3);for(unsigned row=0;row<768;++row)for(unsigned col=0;col<period;++col){
                uint8_t c=col==0?0xe6:col%3==1?uint8_t(row):col%3==2?uint8_t(col*13):random_byte();
                raw.push_back(row%97==23?random_byte():c);
            }
            raw.push_back(209);raw.push_back(177);
            auto h=recordview::detect(raw);check(h.period==period);
            for(unsigned w:{4u,5u,8u})verify("binrecords1",raw,w);
            auto ports=openstruct::split("binrecords1",raw,5);Reader d(ports[0]);d.varint();d.varint();d.varint();check(d.varint()>0);
            auto bad=ports;bad[0].push_back(0);rejected([&]{openstruct::restore("binrecords1",bad);});
            bad=ports;bad[1].push_back(1);rejected([&]{openstruct::restore("binrecords1",bad);});
        }
        auto j=bytes("  [1, 12,\n [4,5]  , {\"x\":\"a,b]\"},\n\"A\",\"AA\", true,false,null] \r\n");
        verify("jsonarrayports1",j,5);auto jp=openstruct::split("jsonarrayports1",j,5);
        auto bad=jp;bad[2][0]=255;rejected([&]{openstruct::restore("jsonarrayports1",bad);});
        bad=jp;bad[1][0]=11;rejected([&]{openstruct::restore("jsonarrayports1",bad);});
        for(auto invalid:{"[1,]","[\",x]\"] tail","[1]","[{},[2,]]"})rejected([&]{openstruct::split("jsonarrayports1",bytes(invalid),5);});
        std::cout<<"Stage8: 18 binary round trips across 3 learned record periods, shifted rows, exceptions and high-entropy abstention; 5-way JSON exact and malformed metadata rejected\n";
    }

    std::string rec,xml="<r><!--TEXT--><![CDATA[<x/>]]>";
    for(unsigned i=0;i<512;++i){
        rec+="{\"s\":\"v"+std::to_string(i%17)+"\",\"k\":"+std::to_string(i)+",\"d\":-123.40,\"id\":\"0009\"}\r\n";
        xml+="<w source='a > b'>"+std::to_string(i)+"&amp;</w><z> \tR</z>";
    }
    rec+="unique tail only";xml+="</r>";
    auto r=bytes(rec),x=bytes(xml);x.insert(x.begin()+8,0);
    unsigned c=0;for(unsigned n=3;n<=8;++n){
        verify("recordports1",r,n);verify("recordrawports1",r,n);verify("xmlports1",x,n);c+=3;
        if(n>=4){verify("recordfields1",r,n);++c;}
        if(n>=5){verify("xmlfields1",x,n);++c;}
    }
    auto a=bytes("<r><x k='a>b' q=\"c &amp; d\">123</x><!-- = 'keep' --><![CDATA[q='z']]></r>");
    verify("xmlattrs1",a,7);verify("xmlattrs1",a,8);c+=2;
    auto attrs=openstruct::split("xmlattrs1",a,7);
    check(attrs[5]==bytes("a>bc &amp; d"));
    auto wrong=attrs;wrong.back().pop_back();rejected([&]{openstruct::restore("xmlattrs1",wrong);});
    // Malformed template count, cells and expansion rejected before allocating.
    Bytes forged;put_varint(forged,1);put_varint(forged,1024);put_varint(forged,2000000);
    rejected([&]{openstruct::record_inverse(forged,1u<<20);});
    Bytes over;put_varint(over,1);put_varint(over,0);put_varint(over,100);put_varint(over,100);
    rejected([&]{openstruct::record_inverse(over,101);});
    Bytes xmlbad;put_varint(xmlbad,0);put_varint(xmlbad,openstruct::maxitems+1);put_varint(xmlbad,0);
    rejected([&]{openstruct::xml_inverse(xmlbad,1);});
    {
        openstruct::Session rs(r),xs(x),none(r,0);
        for(unsigned n=3;n<=8;++n){
            for(auto op:{"recordports1","recordrawports1","recordfields1"}){
                if(!openstruct::arity(op,n))continue;
                check(rs.ports(op,n)==openstruct::split(op,r,n));
            }
            for(auto op:{"xmlports1","xmlfields1","xmlattrs1"}){
                if(!openstruct::arity(op,n))continue;
                if(std::string_view(op)=="xmlattrs1")continue;
                check(xs.ports(op,n)==openstruct::split(op,x,n));
            }
        }
        check(rs.scans()==1&&rs.hits()>0&&xs.scans()==1&&xs.hits()>0);
        check(rs.retained_bytes()<=openstruct::Session::default_cap);
        check(xs.retained_bytes()<=openstruct::Session::default_cap);
        check(none.ports("recordports1",3)==openstruct::split("recordports1",r,3));
        check(none.scans()==1&&none.hits()==0&&none.retained_bytes()==0);
        openstruct::Session attr(a);
        check(attr.ports("xmlattrs1",7)==openstruct::split("xmlattrs1",a,7));
        check(attr.ports("xmlattrs1",8)==openstruct::split("xmlattrs1",a,8));
        check(attr.scans()==1&&attr.hits()==1);
        auto junk=bytes("no parse");openstruct::Session bad(junk);
        rejected([&]{bad.ports("recordports1",4);});
        rejected([&]{bad.ports("xmlports1",4);});
    }
    const auto eligible=[](const auto& list,const std::string& op){return std::any_of(list.begin(),list.end(),[&](auto& p){return p.op==op;});};
    auto record_ops=dynamic::discover_uniform(r,dynamic::Kind::Bytes);
    auto xml_ops=dynamic::discover_uniform(x,dynamic::Kind::Bytes);
    check(eligible(record_ops,"recordports1")&&eligible(record_ops,"recordrawports1"));
    check(eligible(xml_ops,"xmlports1")&&eligible(xml_ops,"xmlfields1"));
    auto fields=openstruct::split("xmlfields1",bytes("<r><a>hello</a><b>12</b><a>x</a></r>"),6);
    check(fields[4]==bytes("hellox")&&fields[5]==bytes("12")&&fields[2]==Bytes({0,1,0})&&fields[3]==Bytes({5,2,1}));
    fields[2][0]=2;rejected([&]{openstruct::restore("xmlfields1",fields);});
    rejected([&]{openstruct::split("xmlfields1",x,4);});
    rejected([&]{openstruct::split("recordports1",bytes("no parse"),4);});
    auto many=bytes("<r>");for(int i=0;i<513;++i){auto tag="n"+std::to_string(i);auto s=bytes("<"+tag+">v</"+tag+">");many.insert(many.end(),s.begin(),s.end());}
    auto close=bytes("</r>");many.insert(many.end(),close.begin(),close.end());verify("xmlfields1",many,8);
    std::cout<<c+1<<" positive arity/shape cases with truncation/trailing checks; field identities and discover verified\n";
}
void cache_bench(std::string_view family,const char* file){
    std::ifstream in(file,std::ios::binary);check(bool(in));Bytes raw(std::istreambuf_iterator<char>(in),{});
    std::vector<std::pair<std::string,unsigned>> tasks;
    if(family=="record")tasks={{"recordports1",3},{"recordports1",4},{"recordports1",6},{"recordfields1",6},{"recordrawports1",4}};
    else if(family=="xml")tasks={{"xmlports1",3},{"xmlports1",4},{"xmlports1",6},{"xmlfields1",6},{"xmlattrs1",7}};
    else throw std::runtime_error("cache family");
    using Clock=std::chrono::steady_clock;
    std::vector<double> direct_times,cache_times;size_t scans=0,hits=0,retained=0,valid=0;
    // Determine applicability once; every timed round compares the same
    // successful operations, not a hand-selected winner.
    std::vector<std::pair<std::string,unsigned>> eligible;
    for(auto [op,n]:tasks)try{
        auto v=openstruct::split(op,raw,n);check(openstruct::restore(op,v)==raw);eligible.emplace_back(op,n);
    }catch(const Error&){}
    check(!eligible.empty());valid=eligible.size();
    for(unsigned rep=0;rep<3;++rep){
        std::map<std::pair<std::string,unsigned>,std::vector<Bytes>> direct;
        // All representations materialized in streaming order; do not hold
        // a candidate's full byte vectors during timing past its lifetime.
        size_t bytes_direct=0,bytes_cached=0;auto t0=Clock::now();
        for(auto [op,n]:eligible){auto v=openstruct::split(op,raw,n);for(auto& p:v)bytes_direct+=p.size();}
        auto t1=Clock::now();openstruct::Session session(raw);
        for(auto [op,n]:eligible){auto v=session.ports(op,n);for(auto& p:v)bytes_cached+=p.size();}
        auto t2=Clock::now();check(bytes_cached==bytes_direct);
        direct_times.push_back(std::chrono::duration<double,std::milli>(t1-t0).count());
        cache_times.push_back(std::chrono::duration<double,std::milli>(t2-t1).count());
        scans=session.scans();hits=session.hits();retained=session.peak_bytes();
        for(auto [op,n]:eligible){auto cached=session.ports(op,n);check(cached==openstruct::split(op,raw,n));check(openstruct::restore(op,cached)==raw);}
    }
    std::sort(direct_times.begin(),direct_times.end());std::sort(cache_times.begin(),cache_times.end());
    std::cout<<"{\"eligible\":"<<valid<<",\"raw_bytes\":"<<raw.size()
             <<",\"direct_parse_count\":"<<valid<<",\"cached_parse_count\":"<<scans
             <<",\"cache_hits\":"<<hits<<",\"retained_bytes\":"<<retained
             <<",\"direct_ms_median\":"<<direct_times[1]<<",\"cached_ms_median\":"<<cache_times[1]
             <<",\"byte_equal\":true}\n";
}
#include "open_view_probe.inc"
void rank(const std::string& op,unsigned n,const char* file){
    std::ifstream in(file,std::ios::binary);check(bool(in));Bytes raw(std::istreambuf_iterator<char>(in),{});
    auto parts=openstruct::split(op,raw,n);
    const std::vector<std::string> actions={"store.v1","zstd.v1(level=9)","lzma2.xz.v1(level=6,extreme=0)","cm.v1","wrt.v1->zstd.v1(level=9)","bwt.v1->cm.v1"};
    std::string g="in:"+op+":",lanes;
    for(unsigned i=0;i<n;++i){g+=(i?"+s":"s")+std::to_string(i);lanes+=(i?"+p":"p")+std::to_string(i);}
    for(unsigned i=0;i<n;++i){
        std::string win;size_t best=size_t(-1);
        for(auto& action:actions)try{
            auto chain=parse_chain(action);auto encoded=encode_chain(chain,parts[i]);
            if(decode_chain(chain,encoded.data,encoded.node_metadata)!=parts[i])continue;
            auto cost=encoded.data.size()+serialize_metadata(encoded.node_metadata).size()+action.size();
            if(cost<best){best=cost;win=action;}
        }catch(const Error&){}
        check(!win.empty());g+="|s"+std::to_string(i)+":"+win+":p"+std::to_string(i);
    }
    std::cout<<g+"|"+lanes+":join:out"<<"\n";
}
}
int main(int argc,char** argv){try{
    register_builtin_codecs();if(argc==3&&std::string_view(argv[1])=="probe")open_probe(argv[2]);else if(argc==4&&std::string_view(argv[1])=="cache")cache_bench(argv[2],argv[3]);else if(argc==4)rank(argv[1],unsigned(std::stoul(argv[2])),argv[3]);else unit();
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
