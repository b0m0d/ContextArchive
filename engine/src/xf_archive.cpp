// ACP-XF1 experimental cross-file container. All integers and allocation sizes checked.
#include "ac/xf_archive.hpp"
#include "ac/xf_types.hpp"
#include "ac/xf_typed.hpp"
#include "ac/xf_mixed.hpp"
#include "ac/xf_reference.hpp"
#include "ac/xf_codec.hpp"
#include "xf_field_pool.hpp"
#include "xf_binary_pool.hpp"
#include "ac/archive.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cctype>
#include <fstream>
#include <iostream>
#include <random>
#include <set>
#include <sstream>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#elif defined(__linux__)
#include <linux/fs.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
namespace ac::xf {
namespace {
constexpr size_t cap=64ull<<20, maxFrame=cap, capDisk=100ull<<20, maxEnt=10000, maxManifest=8ull<<20;
const Blob magic{'A','C','P','X','F',1,13,10};
struct Entry{std::string name;bool dir;size_t sz;uint64_t stamp;uint32_t crc;bool ro;};
struct Tree{std::vector<Entry> e;Blobs f;};
constexpr int only_internal=-2;
bool is_own(int id){return id==0||(id>=3&&id<=6);}
bool own_mode(int mode){return mode==only_internal;}
struct Stats{int backend=-1;size_t clips=0;std::vector<std::string> groups;};
void ck(bool ok,const char* why){if(!ok)fail(why);}
struct Cur{const Blob& b;size_t i=0;
 size_t left()const{return b.size()-i;}
 uint8_t byte(){ck(i<b.size(),"XF truncated");return b[i++];}
 uint64_t var(){uint64_t n=0;for(unsigned k=0;k<10;k++){auto v=byte();if(k==9)ck(v<2,"XF integer overflow");n|=uint64_t(v&127)<<(7*k);if(!(v&128))return n;}fail("XF bad integer");}
 size_t low(size_t m){auto v=var();ck(v<=m,"XF count exceeds cap");return size_t(v);}
 uint64_t num(unsigned len){uint64_t n=0;for(unsigned k=0;k<len;k++)n|=uint64_t(byte())<<(8*k);return n;}
 Blob take(size_t n){ck(n<=left(),"XF truncated data");Blob x(b.begin()+i,b.begin()+i+n);i+=n;return x;}
};
void add(Blob& a,const Blob& b){a.insert(a.end(),b.begin(),b.end());}
Blob load(const fs::path& p,size_t limit){auto n=fs::file_size(p);ck(n<=limit,"XF input exceeds size limit");Blob x(size_t(n),0);std::ifstream f(p,std::ios::binary);ck(bool(f),"XF input open");if(n)f.read((char*)x.data(),n);ck(bool(f)&&f.peek()==EOF,"XF input changed");return x;}
void save(const fs::path& p,const Blob& b){ck(!fs::exists(p),"XF staged file exists");std::ofstream f(p,std::ios::binary);ck(bool(f),"XF output open");if(!b.empty())f.write((const char*)b.data(),b.size());f.close();ck(bool(f),"XF write failed");}
std::string lower(std::string s){for(char& c:s)if(c>='A'&&c<='Z')c+=32;return s;}
void valid(const std::string& s){ck(!s.empty()&&s.size()<=4096&&s.find('\\')==s.npos&&normalize_archive_path(s)==s,"XF noncanonical path");(void)safe_relative_path(s);
 std::istringstream in(s);std::string c;while(std::getline(in,c,'/')){ck(c!="."&&c!=".."&&!c.empty()&&c.back()!=' '&&c.back()!='.',"XF invalid component");
 for(unsigned char k:c)ck(k>=32&&std::string("<>:\"|?*").find(char(k))==std::string::npos,"XF invalid name");
 auto stem=lower(c.substr(0,c.find('.')));ck(stem!="nul"&&stem!="con"&&stem!="prn"&&stem!="aux"&&!(stem.size()==4&&(stem.substr(0,3)=="com"||stem.substr(0,3)=="lpt")&&stem[3]>='0'&&stem[3]<='9'),"XF reserved name");}}
struct Stage{fs::path p;explicit Stage(const fs::path& parent){std::random_device r;for(int k=0;k<50;k++){auto q=parent/(".ac-xf-stage-"+std::to_string(r())+"-"+std::to_string(r()));if(fs::create_directory(q)){p=q;return;}}fail("XF temp directory");}
 ~Stage(){if(!p.empty()){std::error_code e;fs::remove_all(p,e);}}};
bool special(const fs::path& p){
#ifdef _WIN32
 auto a=GetFileAttributesW(p.c_str());return a==INVALID_FILE_ATTRIBUTES||(a&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DEVICE));
#else
 return fs::is_symlink(fs::symlink_status(p));
#endif
}
uint64_t stamp(const fs::path& p){
#ifdef _WIN32
 WIN32_FILE_ATTRIBUTE_DATA a{};ck(GetFileAttributesExW(p.c_str(),GetFileExInfoStandard,&a),"XF stat failed");return uint64_t(a.ftLastWriteTime.dwLowDateTime)|(uint64_t(a.ftLastWriteTime.dwHighDateTime)<<32);
#else
 auto t=fs::file_time_type::clock::to_sys(fs::last_write_time(p));return 116444736000000000ull+std::chrono::duration_cast<std::chrono::nanoseconds>(t.time_since_epoch()).count()/100;
#endif
}
bool readonly(const fs::path& p){
#ifdef _WIN32
 return (GetFileAttributesW(p.c_str())&FILE_ATTRIBUTE_READONLY)!=0;
#else
 return (fs::status(p).permissions()&fs::perms::owner_write)==fs::perms::none;
#endif
}
void metadata(const fs::path& p,const Entry& e){
#ifdef _WIN32
 HANDLE h=CreateFileW(p.c_str(),FILE_WRITE_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
 ck(h!=INVALID_HANDLE_VALUE,"XF restore timestamp open");FILETIME t{DWORD(e.stamp),DWORD(e.stamp>>32)};bool ok=SetFileTime(h,nullptr,nullptr,&t);CloseHandle(h);ck(ok,"XF restore timestamp");
 if(e.ro&&!e.dir)ck(SetFileAttributesW(p.c_str(),GetFileAttributesW(p.c_str())|FILE_ATTRIBUTE_READONLY),"XF restore attributes");
#else
 ck(e.stamp>=116444736000000000ull&&e.stamp-116444736000000000ull<=90000000000000000ull,"XF time out of range");
 auto sys=std::chrono::sys_time<std::chrono::nanoseconds>(std::chrono::nanoseconds((e.stamp-116444736000000000ull)*100));fs::last_write_time(p,fs::file_time_type::clock::from_sys(sys));
 if(e.ro&&!e.dir)fs::permissions(p,fs::perms::owner_write,fs::perm_options::remove);
#endif
}
Tree scan(const fs::path& root){ck(fs::is_directory(root)&&!special(root),"XF requires a regular directory");Tree t;std::vector<std::pair<std::string,fs::path>> all;
 for(const auto& x:fs::recursive_directory_iterator(root)){ck(all.size()<maxEnt&&!special(x.path()),"XF unsupported entry/link or too many entries");ck(x.is_directory()||x.is_regular_file(),"XF unsupported file");
 auto name=path_to_utf8(x.path().lexically_relative(root).generic_u8string());valid(name);all.emplace_back(name,x.path());}
 std::sort(all.begin(),all.end());size_t sum=0;for(const auto& [n,p]:all){bool d=fs::is_directory(p);Entry e{n,d,0,stamp(p),0,readonly(p)};if(!d){Blob b=load(p,cap-sum);sum+=b.size();e.sz=b.size();e.crc=crc32c(b);t.f.push_back(std::move(b));}t.e.push_back(e);}return t;}
Blob manifest(const Tree& t){Blob m;put_varint(m,t.e.size());std::string prev;for(const auto& e:t.e){size_t a=0;while(a<prev.size()&&a<e.name.size()&&prev[a]==e.name[a])a++;put_varint(m,a);put_varint(m,e.name.size()-a);m.insert(m.end(),e.name.begin()+a,e.name.end());put_u8(m,(e.dir?1:0)|(e.ro?2:0));put_u64(m,e.stamp);if(!e.dir){put_varint(m,e.sz);put_u32(m,e.crc);}prev=e.name;}ck(m.size()<=maxManifest,"XF manifest too large");return m;}
Tree unmanifest(const Blob& m){Tree t;Cur c{m};size_t n=c.low(maxEnt),sum=0;std::string prev;std::set<std::string> seen,dirs;
 for(size_t k=0;k<n;k++){auto a=c.low(prev.size());auto tail=c.take(c.low(4096-a));std::string name=prev.substr(0,a)+std::string(tail.begin(),tail.end());valid(name);ck(k==0||name>prev,"XF unordered manifest");ck(seen.insert(lower(name)).second,"XF name collision");auto slash=name.rfind('/');ck(slash==name.npos||dirs.count(name.substr(0,slash)),"XF parent not a directory");auto flag=c.byte();ck(flag<=3,"XF flags");Entry e{name,bool(flag&1),0,c.num(8),0,bool(flag&2)};if(e.dir)dirs.insert(name);else{e.sz=c.low(cap-sum);sum+=e.sz;e.crc=uint32_t(c.num(4));}t.e.push_back(e);prev=name;}ck(!c.left(),"XF extra manifest bytes");return t;}
Blob stream(const Blob& raw,Stats& st){ck(raw.size()<=maxFrame,"XF generated stream too large");Blob best;for(int id:{0,1,2,3,4,5,6}){if(own_mode(st.backend)?!is_own(id):id>2)continue;if(st.backend>=0&&st.backend!=id)continue;Blob z,b;if(!codec_encode(id,raw,z))continue;b.push_back(uint8_t(id));put_varint(b,raw.size());put_varint(b,z.size());add(b,z);
 if(best.empty()||b.size()<best.size()){Blob check;if(codec_decode(id,z,raw.size(),check)&&check==raw)best=std::move(b);}st.clips++;}ck(!best.empty(),"XF no working terminal");return best;}
Blob readstream(Cur& c,size_t limit,int version){int id=c.byte();ck(version>=4?id<=6:(version==3?is_own(id):id<=2),"XF unknown terminal");size_t raw=c.low(limit),len=c.low(capDisk);auto z=c.take(len);Blob b;ck(codec_decode(id,z,raw,b)&&b.size()==raw,"XF stream decode failed");return b;}

const char* tr_name(int tr){return tr==0?"solid":tr==1?"afm":tr==2?"tzif":tr==3?"mixed":tr==4?"reference":tr==5?"fieldpool":"binfieldpool";}
std::vector<Entry> onlyfiles(const Tree& t){std::vector<Entry> ret;for(auto& e:t.e)if(!e.dir)ret.push_back(e);return ret;}
bool unpack_frame(int tr,const Blob& q,const std::vector<size_t>& sizes,Blobs& b){
 if(tr==0){size_t pos=0;b.clear();for(auto s:sizes){if(s>q.size()-pos)return false;b.emplace_back(q.begin()+pos,q.begin()+pos+s);pos+=s;}return pos==q.size();}
 if(tr==1)return afm_decode(q,sizes,b);if(tr==2)return tzif_decode(q,sizes,b);if(tr==3)return mixed_decode(q,sizes,b);if(tr==4)return reference_decode(q,sizes,b);if(tr==5)return fieldpool::decode(q,sizes,b);if(tr==6)return binarypool::decode(q,sizes,b);return false;}
struct Group{std::vector<size_t> ids;int kind;};
Blob group(const Group& g,const Tree& t,const std::vector<Entry>& files,Stats& st){
 Blob best;std::vector<std::string> names;std::vector<size_t> sizes;Blobs vals;int bestTr=-1;size_t bestParts=0;std::string winningCodecs;
 for(auto id:g.ids){names.push_back(files.at(id).name);vals.push_back(t.f.at(id));sizes.push_back(vals.back().size());}
 std::string bestDesc;for(int variant=0;variant<=8;variant++){
 const bool local=variant==6||variant==8;const int tr=variant<5?variant:variant<7?5:6;
 // g.kind 5/8 are complete-field arms with raw fallbacks, 6/7 and 9/10 are ablations.
 if(g.kind>=5){const bool bin=g.kind>=8;const int mode=g.kind-(bin?8:5);
   if(!(mode==0&&(tr==0||tr==(bin?6:5)))&&!(mode!=0&&tr==(bin?6:5)&&local==(mode==2)))continue;
 }else if(tr>=5||(tr&&tr!=g.kind&&!(g.kind==-1&&tr<=3)))continue;Blob q;bool ok=true;std::vector<size_t> fieldLens;std::string desc;
 if(tr==0){for(const auto& b:vals)add(q,b);}else if(tr==1)ok=afm_encode(names,vals,q);else if(tr==2)ok=tzif_encode(names,vals,q);else if(tr==3)ok=mixed_encode(names,vals,q);else if(tr==4)ok=reference_encode(names,vals,q);else if(tr==5)ok=fieldpool::encode(vals,q,fieldLens,[&](const Blob& b){return stream(b,st).size();},desc,local);else ok=binarypool::encode(vals,q,fieldLens,desc,local);
 if(!ok||q.size()>maxFrame)continue;
 Blobs recon;if(!unpack_frame(tr,q,sizes,recon)||recon!=vals)continue;
 std::vector<std::vector<size_t>> splits{{q.size()}};std::vector<size_t> lens;
 if(tr==3 && mixed_lane_sizes(q,sizes,lens) && lens.size()>1 && lens.size()<=256)splits.push_back(lens);
 if(tr==1 && afm_lane_sizes(q,sizes,lens) && lens.size()>1 && lens.size()<=256)splits.push_back(lens); if(tr==2 && tzif_lane_sizes(q,sizes,lens) && lens.size()>1 && lens.size()<=256)splits.push_back(lens);
 if(tr>=5&&fieldLens.size()>1)splits.push_back(fieldLens);
 for(const auto& layout:splits){Blob wire;wire.push_back(uint8_t(tr));put_varint(wire,g.ids.size());for(auto id:g.ids)put_varint(wire,id);
 put_varint(wire,layout.size());size_t pos=0;bool validLayout=true;std::string codecs;
 for(auto n:layout){if(n>q.size()-pos){validLayout=false;break;}Blob span(q.begin()+pos,q.begin()+pos+n);pos+=n;Blob encoded=stream(span,st);if(!codecs.empty())codecs+=",";codecs+=std::to_string(encoded[0]);add(wire,encoded);}
 if(validLayout&&pos==q.size()&&(best.empty()||wire.size()<best.size())){best=std::move(wire);bestTr=tr;bestParts=layout.size();winningCodecs=codecs;bestDesc=desc;}}}
 ck(bestTr>=0,"XF group has no reversible candidate");st.groups.push_back(std::string(tr_name(bestTr))+":"+std::to_string(g.ids.size())+" files/"+std::to_string(bestParts)+" streams:"+winningCodecs+(bestDesc.empty()?"":"/"+bestDesc));return best;
}
bool has_magic(const uint8_t* p){return std::equal(magic.begin(),magic.begin()+5,p)&&(p[5]==1||p[5]==2||p[5]==3||p[5]==4||p[5]==5)&&p[6]==13&&p[7]==10;}
Tree decode(const Blob& arc){
 ck(arc.size()>=magic.size()+5&&arc.size()<=capDisk&&has_magic(arc.data()),"not an XF archive");
 size_t end=arc.size()-4;Cur tail{arc,end};ck(tail.num(4)==crc32c(ByteView(arc).first(end)),"XF archive CRC mismatch");Cur c{arc,magic.size()};auto m=readstream(c,maxManifest,arc[5]);Tree t=unmanifest(m);auto files=onlyfiles(t);t.f.resize(files.size());std::vector<bool> seen(files.size());auto ng=c.low(maxEnt);
 for(size_t z=0;z<ng;z++){int tr=c.byte();ck(tr<=3||(tr==4&&arc[5]>=2)||(tr==5&&arc[5]>=4)||(tr==6&&arc[5]==5),"XF transform id");size_t n=c.low(files.size());ck(n>0,"XF empty group");std::vector<size_t> ids,sizes;for(size_t j=0;j<n;j++){auto id=c.low(files.size()-1);ck(!seen[id],"XF repeated file");seen[id]=true;ids.push_back(id);sizes.push_back(files[id].sz);}
 size_t ns=c.low(256);ck(ns>0,"XF missing stream");Blob q;for(size_t j=0;j<ns;j++){auto b=readstream(c,maxFrame-q.size(),arc[5]);add(q,b);}
 Blobs v;ck(unpack_frame(tr,q,sizes,v)&&v.size()==n,"XF invalid transform");for(size_t j=0;j<n;j++){auto id=ids[j];ck(v[j].size()==sizes[j]&&crc32c(v[j])==files[id].crc,"XF restored member mismatch");t.f[id]=std::move(v[j]);}}
 ck(c.i==end&&std::all_of(seen.begin(),seen.end(),[](bool v){return v;}),"XF incomplete manifest or trailing bytes");return t;
}
Blob encode(const Tree& t,Stats& chosen,const std::string& policy,int backend,bool rawOnly){Stats stat;if(own_mode(backend))stat.backend=backend;Blob m=stream(manifest(t),stat);auto f=onlyfiles(t);std::vector<size_t> all;
 std::map<int,std::vector<size_t>> bins;for(size_t i=0;i<f.size();++i){all.push_back(i);auto ext=lower(path_to_utf8(path_from_utf8(f[i].name).extension()));auto& v=t.f[i];int ty=ext==".afm"?1:((v.size()>=4&&v[0]=='T'&&v[1]=='Z'&&v[2]=='i'&&v[3]=='f')?2:(ext==".csv"||ext==".ttf"||ext==".otf"?3:0));bins[ty].push_back(i);}
 // Encoder-only ordering features. No hash is used to establish equality.
 std::vector<std::vector<Group>> layouts;
 auto single=[&](int kind){std::vector<Group> v;if(!all.empty())v.push_back({all,kind});return v;};
 auto typed=[&](){std::vector<Group> v;for(auto& [ty,ids]:bins)v.push_back({ids,ty});return v;};
 auto clustered=[&](bool variable){
   using Key=std::array<unsigned,5>;std::vector<std::pair<Key,size_t>> keys;
   for(auto id:all){const auto& x=t.f[id];std::array<unsigned,16> h{};size_t n=std::min<size_t>(2048,x.size());unsigned ascii=0,zero=0,lines=0,changes=0;uint8_t prev=0;
     for(size_t j=0;j<n;j++){auto ch=x[(j*x.size())/n];h[ch>>4]++;ascii+=(ch>=32&&ch<=126)||ch==10||ch==13||ch==9;zero+=ch==0;lines+=ch==10;changes+=((prev>>4)!=(ch>>4));prev=ch;}
     auto frac=[&](unsigned v){return unsigned(size_t(v)*8/std::max<size_t>(1,n));};
     keys.push_back({{frac(ascii),frac(zero),unsigned(std::max_element(h.begin(),h.end())-h.begin()),frac(changes),frac(lines)},id});}
   std::stable_sort(keys.begin(),keys.end());std::vector<Group> v;size_t occupied=0;Key prior{};unsigned rolling=0;
   for(const auto& [k,id]:keys){bool split=v.empty();if(!split){const auto count=v.back().ids.size();
     if(variable)split=count>=32||occupied>=262144||(count>=3&&(rolling%7==0||k[0]!=prior[0]||k[1]!=prior[1]));
     else split=count>=32||occupied>=1048576||k[0]!=prior[0]||k[1]!=prior[1]||k[2]!=prior[2];}
     if(split){v.push_back({{},-1});occupied=0;rolling=0;}
     v.back().ids.push_back(id);occupied+=t.f[id].size();
     rolling=rolling*16777619u+unsigned(t.f[id].size())+17*k[0]+31*k[2]+k[3];prior=k;}
   return v;};
 if(policy=="legacy"){layouts.push_back(single(-1));if(bins.size()>1)layouts.push_back(typed());}
 else if(policy=="field-force"||policy=="field-local"){layouts.push_back(single(policy=="field-force"?6:7));}
 else if(policy=="bin-field-force"||policy=="bin-field-local"){layouts.push_back(single(policy=="bin-field-force"?9:10));}
 else if(policy=="field"||policy=="independent"||policy=="bin-field"){if(policy=="bin-field")layouts.push_back(single(8));if(policy=="field"){if(std::any_of(bins.begin(),bins.end(),[](const auto& bin){return bin.first!=0;}))layouts.push_back(typed());layouts.push_back(single(5));}std::vector<Group> sep;for(auto id:all)sep.push_back({{id},0});layouts.push_back(std::move(sep));}
 else {bool pf=policy=="portfolio";if(pf||policy=="solid")layouts.push_back(single(0));
   if(pf||policy=="type")layouts.push_back(typed());
   if(pf||policy=="similar")layouts.push_back(clustered(false));
   if(pf||policy=="variable")layouts.push_back(clustered(true));
   if(pf||policy=="reference")layouts.push_back(single(4));}
 Blob best;for(const auto& layout:layouts){Stats st;st.backend=backend;Blob a=magic;if(own_mode(backend))a[5]=3;add(a,m);put_varint(a,layout.size());for(const auto& g:layout){auto wire=rawOnly?group(Group{g.ids,0},t,f,st):group(g,t,f,st);if(wire[0]==4&&a[5]==1)a[5]=2;if(wire[0]==5)a[5]=4;if(wire[0]==6)a[5]=5;add(a,wire);}put_u32(a,crc32c(a));if(a.size()>capDisk)continue;
 if(best.empty()||a.size()<best.size()){Tree back=decode(a);ck(manifest(back)==manifest(t)&&back.f==t.f,"XF full archive mismatch");best=std::move(a);chosen.groups=st.groups;}stat.clips+=st.clips;}ck(!best.empty(),"XF no verified complete plan");chosen.clips=stat.clips;return best;
}
bool xf_file(const fs::path& p){std::ifstream f(p,std::ios::binary);std::array<uint8_t,8>b{};return bool(f.read((char*)b.data(),8))&&has_magic(b.data());}
std::string json_string(const std::string& str){std::string r="\"";for(char c:str){if(c=='"'||c=='\\')r+='\\';r+=c;}return r+"\"";}
void commitdir(const fs::path& a,const fs::path& b){
#ifdef _WIN32
 publish_file(a,b,false);
#elif defined(__linux__) && defined(SYS_renameat2)
 ck(syscall(SYS_renameat2,AT_FDCWD,a.c_str(),AT_FDCWD,b.c_str(),RENAME_NOREPLACE)==0,"XF cannot publish fresh directory");
#else
 fail("XF directory atomic publish unsupported on this platform");
#endif
}
void restore(const Tree& t,const fs::path& out){ck(!fs::exists(out),"XF destination must be new");Stage tmp(fs::absolute(out).parent_path());auto dest=tmp.p/"files";fs::create_directory(dest);size_t i=0;
 for(const auto& e:t.e){auto p=dest/safe_relative_path(e.name);ck(!fs::exists(p),"XF path aliases earlier entry");if(e.dir)ck(fs::create_directory(p),"XF create directory failed");else{save(p,t.f.at(i));ck(load(p,e.sz)==t.f[i],"XF extraction writeback mismatch");i++;metadata(p,e);}}
 for(auto it=t.e.rbegin();it!=t.e.rend();++it)if(it->dir)metadata(dest/safe_relative_path(it->name),*it);commitdir(dest,fs::absolute(out));}
} // anonymous
int dispatch(const std::string& cmd,const std::vector<std::string>& args){bool pack=cmd=="c"||cmd=="compress";bool dep=cmd=="d"||cmd=="x"||cmd=="decompress";
 bool list=cmd=="list"||cmd=="ls"||cmd=="l";bool info=cmd=="i"||cmd=="info";bool test=cmd=="t"||cmd=="test";
 if(pack&&std::find(args.begin(),args.end(),"--cross-file")==args.end())return -1;
 if(!pack){if(!(dep||list||info||test))return -1;std::string arcpath;for(size_t i=0;i<args.size();i++){if(args[i]=="-o"||args[i]=="--output"||args[i]=="--threads"||args[i]=="--entry"||args[i]=="--select"){i++;continue;}if(!args[i].empty()&&args[i][0]!='-'){arcpath=args[i];break;}}if(arcpath.empty()||!xf_file(path_from_utf8(arcpath)))return -1;}
 std::string in,out,policy="legacy";int backend=-1;bool json=false,hasLayout=false,hasBackend=false,rawOnly=false;for(size_t i=0;i<args.size();i++){const auto& a=args[i];if(a=="--cross-file"&&pack)continue;if(a=="--json"){json=true;continue;}if(a=="-o"||a=="--output"){ck(++i<args.size()&&out.empty(),"XF missing or repeated output");out=args[i];continue;}
 if(pack&&a=="--xf-raw-only"){ck(!rawOnly,"XF repeated raw-only flag");rawOnly=true;continue;}
 if(pack&&a=="--xf-layout"){ck(!hasLayout&&++i<args.size(),"XF layout required once");hasLayout=true;policy=args[i];ck(policy=="solid"||policy=="type"||policy=="similar"||policy=="variable"||policy=="reference"||policy=="portfolio"||policy=="field"||policy=="field-force"||policy=="field-local"||policy=="bin-field"||policy=="bin-field-local"||policy=="bin-field-force"||policy=="independent","XF unknown layout");continue;}
 if(pack&&a=="--xf-backend"){ck(!hasBackend&&++i<args.size(),"XF backend required once");hasBackend=true;auto v=args[i];ck(v=="auto"||v=="store"||v=="zstd"||v=="lzma"||v=="internal","XF unknown backend");backend=v=="auto"?-1:v=="store"?0:v=="zstd"?1:v=="lzma"?2:only_internal;continue;}
 if(a=="--threads"){ck(++i<args.size()&&args[i]=="1","XF supports one thread");continue;}
 if(a.empty()||a[0]=='-'||!in.empty())fail("XF unsupported option or multiple input roots: "+a);in=a;}
 ck(!in.empty(),"XF input required"); if(pack||dep)ck(!out.empty(),"XF specify -o NEW_PATH");else ck(out.empty(),"XF read-only command does not take -o");
 if(pack&&!hasBackend&&!codec_available(1)&&!codec_available(2))backend=only_internal;
 auto p=path_from_utf8(in);if(pack){auto target=fs::absolute(path_from_utf8(out));ck(!fs::exists(target)&&fs::is_directory(target.parent_path()),"XF output must be a new file in an existing directory");auto rel=fs::weakly_canonical(target).lexically_relative(fs::canonical(p));ck(rel.empty()||(*rel.begin())=="..","XF output must be outside input tree");Tree tree=scan(p);Stats st;Blob arc=encode(tree,st,policy,backend,rawOnly);Stage s(target.parent_path());auto tmp=s.p/"archive.tmp";save(tmp,arc);auto readback=decode(load(tmp,capDisk));ck(readback.f==tree.f&&manifest(readback)==manifest(tree),"XF serialized archive readback failed");publish_file(tmp,target,false);
 std::cout<<"{\"format\":\"ACP-XF"<<int(arc[5])<<"\",\"files\":"<<tree.f.size()<<",\"archive_bytes\":"<<arc.size()<<",\"verified\":true,\"terminal_trials\":"<<st.clips<<",\"groups\":[";for(size_t i=0;i<st.groups.size();i++){if(i)std::cout<<',';std::cout<<json_string(st.groups[i]);}std::cout<<"]}\n";return 0;}
 auto packed=load(p,capDisk);auto start=std::chrono::steady_clock::now();Tree t=decode(packed);auto decodeNs=std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now()-start).count();if(dep)restore(t,path_from_utf8(out));if(list&&!json){for(auto& e:t.e)std::cout<<e.name<<'\n';}else{std::cout<<"{\"format\":\"ACP-XF"<<int(packed[5])<<"\",\"native_decode_ns\":"<<decodeNs<<",\"verified\":true,\"files\":"<<t.f.size()<<",\"entries\":[";for(size_t i=0;i<t.e.size();i++){if(i)std::cout<<',';auto& e=t.e[i];std::cout<<"{\"path\":"<<json_string(e.name)<<",\"type\":\""<<(e.dir?"directory":"file")<<"\",\"size\":"<<e.sz<<"}";}std::cout<<"]}\n";}return 0;}
} // namespace ac::xf
