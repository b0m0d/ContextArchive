#include "../src/xf_field_pool.hpp"
#include "../src/xf_binary_pool.hpp"
#include <iostream>
using namespace ac::xf;
Blob blob(const char* s){return Blob(s,s+std::char_traits<char>::length(s));}
int main(){using namespace fieldpool;
 auto a=blob("id,zone,time\r\n0001,A,2001-01-01\r\n0002,B,2001-01-02\nblank exception\n3,C,2001-01-03");
 auto b=blob("zone|id\nC|9\rA|10\r\nC|11\n");Blobs src{a,b},dest;std::vector<size_t> lengths{a.size(),b.size()}, cuts;Blob q;std::string desc;
 auto cost=[](const Blob& b){return b.size();};
 if(!encode(src,q,cuts,cost,desc)||!decode(q,lengths,dest)||src!=dest||desc.find("shared=2")==std::string::npos)return 1;
 for(size_t i=0;i<q.size();++i){Blob t(q.begin(),q.begin()+i);if(decode(t,lengths,dest))return 2;}
 auto t=q;t.push_back(2);if(decode(t,lengths,dest))return 3;
 t=q;t[3]=127;if(decode(t,lengths,dest))return 4;
 auto wrong=lengths;--wrong[0];if(decode(q,wrong,dest))return 5;
 wrong[0]=bytes_cap+1;if(decode(q,wrong,dest))return 6;
 if(encode(Blobs{blob("qwerty"),blob("binary\nxyz")},t,cuts,cost,desc))return 7;
 std::vector<S> d{"0012","0014","0018"};if(lane(d,3).empty()||!lane(d,2).empty())return 8;
 std::vector<S> dates{"2020-01-01","2020-03-02"};if(lane(dates,3).empty())return 9;
 auto g=blob("F = 1 ; E 9 ;\r\nF = 2 ; E 10 ;\r\n");auto z=blob("E 11 ; F = 3 ;\nE 12 ; F = 4 ;\n");
 if(!encode(Blobs{g,z},q,cuts,cost,desc)||!decode(q,{g.size(),z.size()},dest)||dest!=Blobs{g,z})return 10;
 if(!encode(src,q,cuts,cost,desc,true)||desc.find("scope=local;shared=0;eligible=2")==std::string::npos||!decode(q,lengths,dest)||src!=dest)return 11;
 Blobs binary;for(unsigned j=0;j<3;j++){Blob b(j+1,188);for(unsigned row=0;row<600;row++){b.push_back(0);b.push_back(uint8_t(row+j));b.push_back(0);b.push_back(uint8_t(row*73+j*7));b.push_back(42);b.push_back(uint8_t(row/13));}b.push_back(44);binary.push_back(std::move(b));}
 std::vector<size_t> bs;for(auto& b:binary)bs.push_back(b.size());
 for(bool isolated:{false,true}){if(!binarypool::encode(binary,q,cuts,desc,isolated)||!binarypool::decode(q,bs,dest)||binary!=dest)return 12;
 auto truncated=q;truncated.pop_back();if(binarypool::decode(truncated,bs,dest))return 13;
 auto bad=q;bad[3]=255;bad[4]=255;if(binarypool::decode(bad,bs,dest))return 14;}
 std::cout<<"fieldpool named rows/keys/column reordering/partial sharing/EOLs/opaque exceptions verified; all truncated prefixes rejected\n";
}
