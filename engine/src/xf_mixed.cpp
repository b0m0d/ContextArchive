#include "ac/xf_mixed.hpp"
#include <algorithm>
#include <cstdint>
#include <map>
#include <tuple>
#include <utility>

namespace ac::xf {
namespace {
using N=std::size_t; using U=std::uint64_t;
constexpr N Limit=64u*1024*1024, MaxFrame=96u*1024*1024, MaxPieces=2u*1024*1024, MaxFiles=10000, MaxLanes=65536;
struct Seg {U key; N at,n;}; using Segs=std::vector<Seg>;
constexpr U key(unsigned category,U id=0){return (U(category)<<56)|id;}
bool emit(Segs& s,U k,N a,N n){if(!n)return true;if(s.size()>=MaxPieces)return false;s.push_back({k,a,n});return true;}
unsigned be16(const Blob& b,N p){return (unsigned(b[p])<<8)|b[p+1];}
unsigned be32(const Blob& b,N p){return (unsigned(b[p])<<24)|(unsigned(b[p+1])<<16)|(unsigned(b[p+2])<<8)|unsigned(b[p+3]);}
void var(Blob& b,N n){while(n>=128){b.push_back(static_cast<std::uint8_t>((n&127)|128));n>>=7;}b.push_back(static_cast<std::uint8_t>(n));}
bool num(const Blob& b,N& p,N cap,N& val){val=0;for(unsigned j=0;j<5;++j){if(p>=b.size())return false;unsigned z=b[p++],lo=z&127;U v=U(val)+(U(lo)<<(7*j));if(v>cap)return false;val=N(v);if(z<128)return j==0||lo!=0;}return false;}
std::string ext(const std::string& n){auto i=n.find_last_of('.');if(i==std::string::npos||n.size()-i>12)return {};std::string e=n.substr(i);for(auto& c:e)if(c>='A'&&c<='Z')c=char(c-'A'+'a');return e;}
bool csv(const Blob& b,std::map<Blob,N>& schema,N& chosen,Segs& s){
    // Strict unquoted CSV only. Preserve spelling, comments-as-data, delimiters and each exact EOL.
    if(b.empty())return false;
    N nl=0;while(nl<b.size()&&b[nl]!='\n'&&b[nl]!='\r'){if(nl>=4096)return false;++nl;}
    if(nl==0||nl==b.size())return false;
    Blob hdr(b.begin(),b.begin()+nl);N cols=1+std::count(hdr.begin(),hdr.end(),',');if(cols<2||cols>64)return false;
    auto it=schema.find(hdr);chosen=it==schema.end()?schema.size():it->second;
    N a=0,rows=0;
    while(a<b.size()){N end=a;while(end<b.size()&&b[end]!='\r'&&b[end]!='\n'){if(b[end]=='"'||b[end]==0)return false;++end;}
        N stop=end;if(stop<b.size()&&b[stop]=='\r')++stop;if(stop<b.size()&&b[stop]=='\n')++stop;
        N c=0,start=a;for(N i=a;i<=end;++i)if(i==end||b[i]==','){
            if(c>=cols||!emit(s,key(2,chosen*128+c),start,i-start))return false;++c;
            if(i!=end&&!emit(s,key(3,0),i,1))return false;start=i+1;
        }
        if(c!=cols||!emit(s,key(3,1),end,stop-end))return false;++rows;a=stop;
    }
    if(rows<3)return false;
    if(it==schema.end())schema.emplace(std::move(hdr),chosen);
    return true;
}
struct Tab {unsigned tag;N p,n;};
constexpr unsigned tag4(char a,char b,char c,char d){return(unsigned(a)<<24)|(unsigned(b)<<16)|(unsigned(c)<<8)|unsigned(d);}
bool glyph(const Blob& b,N at,N length,Segs& s){
    if(length<10)return emit(s,key(6,0),at,length);
    unsigned contours=be16(b,at);if(!contours||contours>=32768)return emit(s,key(6,!contours?1:2),at,length);
    N j=10+2*N(contours);if(j+2>length)return emit(s,key(6,0),at,length);
    N count=1+N(be16(b,at+j-2));N k=j+2+be16(b,at+j);if(k>length)return emit(s,key(6,0),at,length);
    N i=k,n=0,x=0,y=0;while(n<count){if(i>=length)return emit(s,key(6,0),at,length);
        unsigned f=b[at+i++];N run=1;if(f&8){if(i>=length)return emit(s,key(6,0),at,length);run+=b[at+i++];}
        if(run>count-n)return emit(s,key(6,0),at,length);n+=run;x+=run*((f&2)?1:((f&16)?0:2));y+=run*((f&4)?1:((f&32)?0:2));
    }
    if(x>length-i||y>length-i-x)return emit(s,key(6,0),at,length);
    N edges[]={0,10,j,k,i,i+x,i+x+y,length};for(unsigned z=0;z<7;z++)if(!emit(s,key(6,3+z),at+edges[z],edges[z+1]-edges[z]))return false;
    return true;
}
bool sfnt(const Blob& b,Segs& s){
    if(b.size()<12||(be32(b,0)!=0x10000u&&be32(b,0)!=tag4('O','T','T','O')))return false;
    N nt=be16(b,4);if(!nt||nt>256||12+16*nt>b.size())return false;
    std::map<unsigned,Tab> by;std::vector<Tab> sorted;
    for(N i=0;i<nt;++i){N h=12+16*i;Tab t{be32(b,h),be32(b,h+8),be32(b,h+12)};if(t.p>b.size()||t.n>b.size()-t.p||!by.emplace(t.tag,t).second)return false;sorted.push_back(t);}
    std::sort(sorted.begin(),sorted.end(),[](auto a,auto z){return std::tie(a.p,a.n,a.tag)<std::tie(z.p,z.n,z.tag);});
    constexpr auto gly=tag4('g','l','y','f'),head=tag4('h','e','a','d'),loc=tag4('l','o','c','a'),mp=tag4('m','a','x','p');
    std::vector<N> offs;
    if(by.count(gly)&&by.count(head)&&by.count(mp)&&by.count(loc)&&by[head].n>=52&&by[mp].n>=6){
        unsigned wide=be16(b,by[head].p+50);N ng=1+N(be16(b,by[mp].p+4));N step=wide?4:2;
        if(wide<=1&&ng*step<=by[loc].n){for(N i=0;i<ng;i++){N p=by[loc].p+i*step;offs.push_back(wide?be32(b,p):2*N(be16(b,p)));}
            if(offs.front()!=0||offs.back()>by[gly].n||!std::is_sorted(offs.begin(),offs.end()))offs.clear();}
    }
    N pos=0;
    for(auto t:sorted){
        if(!t.n)continue;
        if(t.p<pos||t.p<12+16*nt||!emit(s,key(4),pos,t.p-pos))return false;
        if(t.tag==gly&&!offs.empty()){for(N i=1;i<offs.size();i++)if(!glyph(b,t.p+offs[i-1],offs[i]-offs[i-1],s))return false;
            if(!emit(s,key(6,10),t.p+offs.back(),t.n-offs.back()))return false;}
        else if(!emit(s,key(5,t.tag),t.p,t.n))return false;
        pos=t.p+t.n;
    }
    return emit(s,key(4),pos,b.size()-pos);
}
struct Layout {std::vector<N> lens,starts;N ctrl=0,recipe=0;};
bool layout(const Blob& b,const std::vector<N>& sizes,Layout& l){
    if(b.size()<6||b.size()>MaxFrame||sizes.size()>MaxFiles||!(b[0]=='M'&&b[1]=='X'&&b[2]=='S'&&b[3]=='1'))return false;
    N p=4,nf=0,nl=0,raw=0,pieces=0;if(!num(b,p,MaxFiles,nf)||nf!=sizes.size()||!num(b,p,MaxLanes,nl))return false;
    for(N i=0;i<nl;i++){N n=0;if(!num(b,p,Limit-raw,n)||!n)return false;l.lens.push_back(n);raw+=n;}
    l.recipe=p; std::vector<N> consumed(nl);
    for(N size:sizes){N count=0,sum=0;if(size>Limit||!num(b,p,MaxPieces-pieces,count))return false;pieces+=count;
        for(N i=0;i<count;i++){N id=0,n=0;if(!num(b,p,MaxLanes,id)||id>=nl||!num(b,p,size-sum,n)||!n||n>l.lens[id]-consumed[id])return false;sum+=n;consumed[id]+=n;}
        if(sum!=size)return false;
    }
    if(raw!=b.size()-p||consumed!=l.lens)return false;
    l.ctrl=p;for(N n:l.lens){l.starts.push_back(p);p+=n;}return true;
}
}
bool mixed_encode(const std::vector<std::string>& names,const Blobs& data,Blob& out){
    if(names.size()!=data.size()||data.size()>MaxFiles)return false;
    std::vector<Segs> rec; std::map<U,N> lengths;std::map<Blob,N> schemas;std::map<N,N> counts;N total=0,nseg=0,fonts=0;bool shared=false;
    for(N i=0;i<data.size();i++){auto& b=data[i];if(b.size()>Limit-total)return false;total+=b.size();Segs s;bool ok=false;auto e=ext(names[i]);
        if(e==".csv"){N id=0;ok=csv(b,schemas,id,s);if(ok&&++counts[id]>=2)shared=true;}
        else if(e==".ttf"||e==".otf"){ok=sfnt(b,s);if(ok&&++fonts>=2)shared=true;}
        if(!ok){s.clear();if(!emit(s,key(1),0,b.size()))return false;}
        if(s.size()>MaxPieces-nseg)return false;nseg+=s.size();N pos=0;for(auto x:s){if(x.at!=pos||x.n>b.size()-pos)return false;pos+=x.n;lengths[x.key]+=x.n;}if(pos!=b.size())return false;rec.push_back(std::move(s));
    }
    if(!shared||lengths.size()>MaxLanes)return false;
    Blob v{'M','X','S','1'};var(v,data.size());var(v,lengths.size());std::map<U,N> ids;std::vector<N> next;N off=0;
    for(auto [k,n]:lengths){N id=ids.size();ids[k]=id;var(v,n);next.push_back(off);off+=n;}
    for(auto& rs:rec){var(v,rs.size());for(auto x:rs){var(v,ids[x.key]);var(v,x.n);}}
    if(v.size()>MaxFrame-total)return false;N base=v.size();v.resize(base+total);
    for(N i=0;i<rec.size();++i)for(auto x:rec[i]){auto& at=next[ids[x.key]];std::copy_n(data[i].begin()+x.at,x.n,v.begin()+base+at);at+=x.n;}
    out=std::move(v);return true;
}
bool mixed_decode(const Blob& b,const std::vector<N>& sizes,Blobs& out){
    Layout l;if(!layout(b,sizes,l))return false;
    N p=l.recipe;Blobs result;result.reserve(sizes.size());for(auto size:sizes){N count=0;if(!num(b,p,MaxPieces,count))return false;Blob v;v.reserve(size);
        for(N i=0;i<count;++i){N id=0,n=0;if(!num(b,p,MaxLanes,id)||!num(b,p,Limit,n))return false;auto& j=l.starts[id];v.insert(v.end(),b.begin()+j,b.begin()+j+n);j+=n;}result.push_back(std::move(v));}
    out=std::move(result);return true;
}
bool mixed_lane_sizes(const Blob& b,const std::vector<N>& sizes,std::vector<N>& out){Layout l;if(!layout(b,sizes,l))return false;l.lens.insert(l.lens.begin(),l.ctrl);out=std::move(l.lens);return true;}
}

