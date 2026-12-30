#include "ac/xf_reference.hpp"
#include <algorithm>
#include <unordered_map>
#include <limits>
namespace ac::xf {
namespace {
constexpr size_t cap=64u<<20, chunk=4096, maxfiles=10000;
void put(Blob& b,size_t v){while(v>=128){b.push_back((v&127)|128);v>>=7;}b.push_back(v);}
bool get(const Blob& b,size_t& p,size_t& v){v=0;for(unsigned s=0;s<=28;s+=7){if(p==b.size())return false;unsigned x=b[p++];if(s==28&&x>15)return false;v|=size_t(x&127)<<s;if(x<128)return s==0||x!=0;}return false;}
using Loc=std::pair<size_t,size_t>;
uint64_t key(const Blob& b,size_t pos,size_t n){uint64_t k=14695981039346656037ULL;for(size_t i=0;i<n;i++)k=(k^b[pos+i])*1099511628211ULL;return k;}
}
bool reference_encode(const std::vector<std::string>& names,const Blobs& data,Blob& frame){
 if(names.size()!=data.size()||data.size()>maxfiles)return false;
 size_t sum=0;for(const auto& b:data){if(b.size()>cap-sum)return false;sum+=b.size();}
 Blob out={'X','R','F',1};put(out,data.size());
 std::unordered_map<uint64_t,std::vector<size_t>> whole;
 std::unordered_map<uint64_t,std::vector<Loc>> segments;
 for(size_t i=0;i<data.size();++i){const Blob& b=data[i];const size_t n=b.size();Blob best{0};best.insert(best.end(),b.begin(),b.end());
 auto take=[&](Blob&& r){if(r.size()<best.size())best.swap(r);};
 auto& w=whole[key(b,0,n)];bool exact=false;for(auto j:w)if(data[j]==b){Blob r{1};put(r,i-j);take(std::move(r));exact=true;break;}
 if(!exact){
 for(size_t d=1;d<=4&&d<=i;++d){const auto& base=data[i-d];size_t m=std::min(n,base.size()),a=0,z=0;
 while(a<m&&b[a]==base[a])++a;
 while(z<m-a&&b[n-z-1]==base[base.size()-z-1])++z;
 if(a+z<4)continue;Blob r{2};put(r,d);put(r,a);put(r,z);r.insert(r.end(),b.begin()+a,b.end()-z);take(std::move(r));}
 if(n>=chunk){Blob ops;size_t count=0,start=0;
 auto literal=[&](size_t end){if(start<end){ops.push_back(0);put(ops,end-start);ops.insert(ops.end(),b.begin()+start,b.begin()+end);++count;}};
 for(size_t p=0;p+chunk<=n;p+=chunk){auto it=segments.find(key(b,p,chunk));if(it==segments.end())continue;
 for(auto loc:it->second){const auto& src=data[loc.first];if(!std::equal(b.begin()+p,b.begin()+p+chunk,src.begin()+loc.second))continue;
 literal(p);ops.push_back(1);put(ops,i-loc.first);put(ops,loc.second);put(ops,chunk);++count;start=p+chunk;break;}}
 literal(n);Blob r{3};put(r,count);r.insert(r.end(),ops.begin(),ops.end());take(std::move(r));}}
 out.insert(out.end(),best.begin(),best.end());
 if(!exact&&w.size()<4)w.push_back(i);
 if(!exact)for(size_t p=0;p+chunk<=n;p+=chunk){auto& v=segments[key(b,p,chunk)];if(v.size()<4)v.emplace_back(i,p);}
 }frame.swap(out);return true;
}
bool reference_decode(const Blob& f,const std::vector<size_t>& sizes,Blobs& data){
 if(sizes.size()>maxfiles||f.size()>cap+maxfiles+16||f.size()<5||f[0]!='X'||f[1]!='R'||f[2]!='F'||f[3]!=1)return false;
 size_t total=0;for(auto n:sizes){if(n>cap-total)return false;total+=n;}
 size_t p=4,ct;if(!get(f,p,ct)||ct!=sizes.size())return false;Blobs out;
 for(auto n:sizes){if(p==f.size())return false;unsigned tag=f[p++];Blob b;
 auto lit=[&](size_t l){if(l>f.size()-p)return false;b.insert(b.end(),f.begin()+p,f.begin()+p+l);p+=l;return true;};
 auto prev=[&](size_t& j){size_t d;if(!get(f,p,d)||!d||d>out.size())return false;j=out.size()-d;return true;};
 if(tag==0){if(!lit(n))return false;}
 else if(tag==1){size_t j;if(!prev(j)||out[j].size()!=n)return false;b=out[j];}
 else if(tag==2){size_t j,a,z;if(!prev(j)||!get(f,p,a)||!get(f,p,z))return false;const auto& base=out[j];auto m=std::min(n,base.size());if(a>m||z>m-a)return false;b.insert(b.end(),base.begin(),base.begin()+a);if(!lit(n-a-z))return false;b.insert(b.end(),base.end()-z,base.end());}
 else if(tag==3){size_t k;if(!get(f,p,k)||!k||k>2*(n/chunk)+1)return false;while(k--){if(p==f.size())return false;unsigned op=f[p++];size_t l;if(op==0){if(!get(f,p,l)||!l||l>n-b.size()||!lit(l))return false;}else if(op==1){size_t j,o;if(!prev(j)||!get(f,p,o)||!get(f,p,l)||l!=chunk||l>n-b.size()||o>out[j].size()||l>out[j].size()-o)return false;b.insert(b.end(),out[j].begin()+o,out[j].begin()+o+l);}else return false;}}
 else return false;if(b.size()!=n)return false;out.push_back(std::move(b));}
 if(p!=f.size())return false;data.swap(out);return true;
}
}
