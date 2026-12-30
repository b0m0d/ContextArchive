// Bounded experimental XF cross-member named-field transform.
// Archive v4. Keys, row shapes and value dictionaries shared across real files;
// original lexical slices, row ordering, exceptions and EOLs are reversible.
#pragma once
#include "ac/xf_types.hpp"
#include <algorithm>
#include <charconv>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
namespace ac::xf::fieldpool {
using S=std::string; using U=uint64_t; using I=int64_t;
constexpr size_t bytes_cap=8u<<20, wire_cap=24u<<20, files_cap=256, rows_cap=220000, cells_cap=650000, lanes_cap=120, shapes_cap=1024, value_cap=1u<<20;
inline void need(bool x){if(!x)throw std::runtime_error("XF field bounds/structure");}
inline void v(Blob& a,U x){while(x>=128){a.push_back(uint8_t(x)|128);x>>=7;}a.push_back(uint8_t(x));}
inline void s(Blob& a,const S& x){v(a,x.size());a.insert(a.end(),x.begin(),x.end());}
struct R{const Blob &b;size_t p=0;U get(U lim){U x=0;for(unsigned i=0;i<9;i++){need(p<b.size());auto c=b[p++];x|=U(c&127)<<(7*i);if(!(c&128)){need((!i||c)&&x<=lim);return x;}}throw std::runtime_error("field integer");}
 S str(size_t lim){size_t n=get(lim);need(n<=b.size()-p);S z(b.begin()+p,b.begin()+p+n);p+=n;return z;}
};
inline U zz(I n){return n>=0?U(n)*2:U(-(n+1))*2+1;}
inline I unzz(U n){return n&1?-I(n>>1)-1:I(n>>1);}
inline bool ident(std::string_view x){if(x.empty()||x.size()>100)return false;bool a=false;for(unsigned char c:x){if(c>126||c<32)return false;if((c>='a'&&c<='z')||(c>='A'&&c<='Z'))a=true;}return a;}
inline bool ws(char c){return c==' '||c=='\t';}
inline S key(S x){size_t a=0,b=x.size();while(a<b&&ws(x[a]))++a;while(b>a&&ws(x[b-1]))--b;x=x.substr(a,b-a);for(char& c:x)if(c>='A'&&c<='Z')c+=32;return x;}
inline bool split(std::string_view x,char delim,std::vector<S>& vals){vals.clear();bool q=false;size_t a=0;for(size_t i=0;i<x.size();++i){if(x[i]=='"'){if(q&&i+1<x.size()&&x[i+1]=='"'){++i;continue;}q=!q;}else if(!q&&x[i]==delim){if(vals.size()>=64)return false;vals.emplace_back(x.substr(a,i-a));a=i+1;}}if(q)return false;vals.emplace_back(x.substr(a));return vals.size()<=64;}
struct T{std::vector<S> lit;std::vector<unsigned> field;bool operator<(const T& o) const{return std::tie(field,lit)<std::tie(o.field,o.lit);}};
struct Row{unsigned shape=0,eol=0;S literal;};
inline bool pairs(std::string_view row,std::vector<S>& keys,std::vector<S>& vals,std::vector<S>& lit){
 keys.clear();vals.clear();lit.clear();size_t p=0,last=0;
 while(p<row.size()){while(p<row.size()&&(ws(row[p])||row[p]==';'))++p;if(p==row.size())break;size_t a=p;
 while(p<row.size()&&((row[p]>='A'&&row[p]<='Z')||(row[p]>='a'&&row[p]<='z')||(p>a&&row[p]>='0'&&row[p]<='9')||row[p]=='_'||row[p]=='.'||row[p]=='-'))++p;
 if(a==p||p-a>80||p==row.size())return false;S name=key(S(row.substr(a,p-a)));size_t before=p;while(p<row.size()&&ws(row[p]))++p;
 bool explicitSep=p<row.size()&&(row[p]==':'||row[p]=='=');if(explicitSep){++p;while(p<row.size()&&ws(row[p]))++p;}else if(before==p)return false;
 auto end=row.find(';',p);if(end==row.npos)end=row.size();
 if(!explicitSep&&keys.empty()&&end==row.size())return false;
 size_t b=end;while(b>p&&ws(row[b-1]))--b;
 lit.emplace_back(row.substr(last,p-last));keys.push_back(name);vals.emplace_back(row.substr(p,b-p));last=b;p=end;
 if(keys.size()>64)return false;
 }
 if(keys.empty())return false;lit.emplace_back(row.substr(last));return true;
}
struct Plan{std::vector<T> shapes;std::vector<std::vector<Row>> files;std::vector<std::vector<S>> lanes;size_t shared=0;};
inline bool plan(const Blobs& in, Plan& x,bool isolate=false){
 if(in.size()<2||in.size()>files_cap)return false;size_t bytes=0,rows=0,cells=0;
 struct Seen{unsigned first;size_t count;bool other;};std::map<S,Seen> seen;std::map<S,unsigned> names;std::map<T,unsigned> unique;
 for(unsigned fi=0;fi<in.size();++fi){auto& raw=in[fi];if(raw.size()>bytes_cap-bytes)return false;bytes+=raw.size();x.files.emplace_back();
 std::string_view data(raw.empty()?"":reinterpret_cast<const char*>(raw.data()),raw.size());
 char delim=0;std::vector<S> header;bool text=data.find('\0')==data.npos;
 if(!text){Row r;r.literal=S(data);x.files.back().push_back(std::move(r));if(++rows>rows_cap)return false;continue;}
 size_t p=0;bool first=true;
 while(p<data.size()){if(++rows>rows_cap)return false;auto e=data.find_first_of("\r\n",p);if(e==data.npos)e=data.size();auto row=data.substr(p,e-p);
 size_t next=e;unsigned ending=0;if(e<data.size()){if(data[next++]=='\r'){ending=2;if(next<data.size()&&data[next]=='\n'){++next;ending=3;}}else ending=1;}
 Row r;r.eol=ending;std::vector<S> keys,vals,lit;bool ok=false;
 if(first&&row.size()<=4096){for(char d:{',','\t','|',';'}){std::vector<S> h;if(split(row,d,h)&&h.size()>=2&&std::all_of(h.begin(),h.end(),[](const S& z){return ident(z)&&z.find_first_of("=;:")==S::npos;})){for(auto& z:h)z=key(z);if(std::set<S>(h.begin(),h.end()).size()==h.size()){header=h;delim=d;break;}}}}
 if(!first&&delim&&row.size()<=value_cap&&split(row,delim,vals)&&vals.size()==header.size()){ok=true;keys=header;lit.assign(keys.size()+1,S(1,delim));lit.front().clear();lit.back().clear();}
 else if(!delim&&row.size()<=65536){ok=pairs(row,keys,vals,lit);}
 if(ok){for(auto& k:keys){auto [it,inserted]=seen.emplace(k,Seen{fi,0,false});++it->second.count;it->second.other|=it->second.first!=fi;if(isolate)k=std::to_string(fi)+char(1)+k;}size_t nnew=0;for(auto& k:keys)nnew+=!names.count(k);if(names.size()+nnew>lanes_cap||cells+keys.size()>cells_cap) return false;
 T t;t.lit=std::move(lit);
 for(auto& k:keys){auto [it,ins]=names.emplace(k,unsigned(names.size()));if(ins)x.lanes.emplace_back();t.field.push_back(it->second);}
 auto f=unique.find(t);if(f==unique.end()){if(unique.size()>=shapes_cap)return false;auto id=unsigned(x.shapes.size()+1);x.shapes.push_back(t);unique.emplace(t,id);r.shape=id;}else r.shape=f->second;
 for(size_t j=0;j<keys.size();j++){auto id=t.field[j];x.lanes[id].push_back(std::move(vals[j]));}cells+=keys.size();
 }else r.literal=S(row);
 x.files.back().push_back(std::move(r));p=next;first=false;}
 }
 for(const auto& entry:seen)if(entry.second.other&&entry.second.count>=4)++x.shared;
 return x.shared>0;
}
inline bool number(const S& x,I& n){if(x.empty()||x.size()>17)return false;auto a=std::from_chars(x.data(),x.data()+x.size(),n);return a.ec==std::errc{}&&a.ptr==x.data()+x.size()&&n>=-1000000000000000LL&&n<=1000000000000000LL&&std::to_string(n)==x;}
inline bool stencil(const S& x,S& mask,I& n){if(x.empty()||x.size()>48)return false;mask=x;n=0;int digits=0;for(char& c:mask){if(c>='0'&&c<='9'){if(++digits>15)return false;n=n*10+(c-'0');c=0;}else if(c!='-'&&c!='/'&&c!=':'&&c!='.'&&c!='T'&&c!='Z'&&c!=' ')return false;}return digits>0;}
inline Blob lane(const std::vector<S>& a,int mode){Blob out{uint8_t(mode)};v(out,a.size());
 if(mode==0){for(auto& z:a)s(out,z);}
 else if(mode==1){std::map<S,size_t> dict;std::vector<const S*> words;std::vector<size_t> inds;
 for(auto& z:a){auto [it,f]=dict.emplace(z,dict.size());if(f){if(dict.size()>32768)return {};words.push_back(&z);}inds.push_back(it->second);}
 if(words.size()*4>a.size()*3)return {};v(out,words.size());for(auto p:words)s(out,*p);for(auto i:inds)v(out,i);
 }else{I prev=0;S mask;bool first=true;for(auto& z:a){I n=0;S m;if(mode==2){if(!number(z,n))return {};}else if(!stencil(z,m,n))return {};
 if(mode==3){if(first){mask=m;s(out,m);}else if(m!=mask)return {};}v(out,zz(n-prev));prev=n;first=false;}}
 return out;
}
template<class Cost> bool encode(const Blobs& in,Blob& out,std::vector<size_t>& sizes,Cost cost,std::string& desc,bool isolate=false){
 try{Plan x;if(!plan(in,x,isolate))return false;Blob c{'F','P',1};v(c,x.lanes.size());v(c,x.shapes.size());
 for(auto& t:x.shapes){v(c,t.field.size());for(size_t j=0;j<t.field.size();j++){s(c,t.lit[j]);v(c,t.field[j]);}s(c,t.lit.back());}
 v(c,x.files.size());for(auto& rows:x.files){v(c,rows.size());for(size_t i=0;i<rows.size();){auto& r=rows[i];size_t j=i+1;while(j<rows.size()&&rows[j].shape==r.shape&&rows[j].eol==r.eol)++j;
 v(c,(r.shape<<2)|r.eol);v(c,j-i);if(!r.shape)for(size_t k=i;k<j;k++)s(c,rows[k].literal);i=j;}}
 Blobs lanes;unsigned counts[4]{};for(auto& field:x.lanes){size_t best=SIZE_MAX;Blob b;for(int m=0;m<4;++m){auto q=lane(field,m);if(q.empty())continue;size_t n=cost(q);if(n<best){best=n;b=std::move(q);}}
 if(b.empty())return false;++counts[b[0]];v(c,b.size());lanes.push_back(std::move(b));}
 if(c.size()>wire_cap)return false;out=std::move(c);sizes={out.size()};for(auto& q:lanes){if(q.size()>wire_cap-out.size())return false;sizes.push_back(q.size());out.insert(out.end(),q.begin(),q.end());}
 desc=std::string(isolate?"scope=local;shared=0;eligible=":"scope=global;shared=")+std::to_string(x.shared)+";raw="+std::to_string(counts[0])+";dict="+std::to_string(counts[1])+";intDelta="+std::to_string(counts[2])+";digitDelta="+std::to_string(counts[3]);
 return true;}catch(const std::exception&){return false;}
}
inline bool decode(const Blob& q,const std::vector<size_t>& fsize,Blobs& dest){
 try{need(q.size()>=3&&q.size()<=wire_cap&&q[0]=='F'&&q[1]=='P'&&q[2]==1);size_t total=0;for(auto n:fsize){need(n<=bytes_cap-total);total+=n;}R c{q,3};
 size_t nf=c.get(lanes_cap),nt=c.get(shapes_cap);need(nf&&nt);std::vector<T> ts(nt);
 size_t structuralBytes=0;for(auto& t:ts){size_t n=c.get(64);need(n);for(size_t j=0;j<n;j++){auto lit=c.str(65536);structuralBytes+=lit.size();need(structuralBytes<=bytes_cap);t.lit.push_back(std::move(lit));t.field.push_back(unsigned(c.get(nf-1)));}auto tail=c.str(65536);structuralBytes+=tail.size();need(structuralBytes<=bytes_cap);t.lit.push_back(std::move(tail));}
 need(fsize.size()<=files_cap&&c.get(files_cap)==fsize.size());size_t rowsLeft=rows_cap,cellsLeft=cells_cap;std::vector<size_t> expected(nf);std::vector<std::vector<Row>> rows(fsize.size());
 for(size_t k=0;k<fsize.size();k++){size_t n=c.get(rowsLeft);rowsLeft-=n;while(n){size_t tag=c.get(nt*4+3),reps=c.get(n);need(reps);n-=reps;unsigned shape=unsigned(tag>>2);
 if(shape){auto& t=ts[shape-1];need(reps<=cellsLeft/t.field.size());cellsLeft-=reps*t.field.size();for(auto idx:t.field)expected[idx]+=reps;}
 for(size_t j=0;j<reps;j++){Row r;r.shape=shape;r.eol=unsigned(tag&3);if(!shape)r.literal=c.str(fsize[k]);rows[k].push_back(std::move(r));}}}
 std::vector<size_t> lens;size_t sum=0;for(size_t k=0;k<nf;k++){size_t n=c.get(q.size()-sum);need(n>=2);sum+=n;lens.push_back(n);}need(q.size()-c.p==sum);
 std::vector<std::vector<S>> data(nf);size_t decoded=0;
 for(size_t k=0;k<nf;k++){Blob part(q.begin()+c.p,q.begin()+c.p+lens[k]);c.p+=lens[k];R d{part,1};unsigned m=part[0];need(m<=3);size_t n=d.get(cells_cap);need(n==expected[k]);std::vector<S> dict;S mask;I prev=0;
 if(m==1){size_t w=d.get(std::min<size_t>(n,32768));need(w);while(w--)dict.push_back(d.str(value_cap));}
 if(m==3){mask=d.str(48);size_t digs=std::count(mask.begin(),mask.end(),char(0));need(digs&&digs<=15);}
 for(size_t j=0;j<n;j++){S z;if(m==0)z=d.str(std::min(value_cap,total-decoded));else if(m==1){const auto& word=dict[d.get(dict.size()-1)];need(word.size()<=total-decoded);z=word;}
 else{I delta=unzz(d.get(4000000000000000ULL));prev+=delta;need(prev>=-1000000000000000LL&&prev<=1000000000000000LL);
 if(m==2)z=std::to_string(prev);else{need(prev>=0);I x=prev;z=mask;for(auto it=z.rbegin();it!=z.rend();++it)if(!*it){*it=char('0'+x%10);x/=10;}need(!x);}}
 need(z.size()<=total-decoded);decoded+=z.size();data[k].push_back(std::move(z));}need(d.p==part.size());}
 Blobs result;std::vector<size_t> at(nf);for(size_t k=0;k<rows.size();k++){Blob b;auto append=[&](const S& z){need(z.size()<=fsize[k]-b.size());b.insert(b.end(),z.begin(),z.end());};
 for(auto& row:rows[k]){if(!row.shape)append(row.literal);else{auto& t=ts[row.shape-1];for(size_t a=0;a<t.field.size();a++){append(t.lit[a]);auto f=t.field[a];need(at[f]<data[f].size());append(data[f][at[f]++]);}append(t.lit.back());}
 if(row.eol)append(row.eol==1?"\n":row.eol==2?"\r":"\r\n");}need(b.size()==fsize[k]);result.push_back(std::move(b));}
 dest=std::move(result);return true;}catch(const std::exception&){return false;}
}
} // namespace
