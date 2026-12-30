#pragma once
#include "ac/common.hpp"
namespace ac::jpeg_ports {
// Transport only: do not parse DCT coefficients, run EXIF or normalize a
// marker. Restart markers, entropy stuffing, original quant/Huffman tables,
// ICC, APP/COM, arbitrary trailing bytes all remain exact.
struct Stats {size_t scans=0,entropy=0,app_bytes=0,markers=0;bool progressive=false;};
inline bool signature(ByteView b){return b.size()>=4 && b[0]==255 && b[1]==216;}
template<class Span>Stats visit(ByteView b,Span span) {
    if(!signature(b)||b.size()>64u*1024*1024)fail("jpeg: incomplete or unbounded image");
    size_t p=2;Stats st;bool sof=false;
    while(p<b.size()){
        if(++st.markers>131072||b[p]!=255)fail("jpeg: marker expected");
        while(p<b.size()&&b[p]==255)++p;
        if(p==b.size())fail("jpeg: marker cut");
        unsigned k=b[p++];
        if(k==0xd9){if(!sof||!st.scans)fail("jpeg: no image scan");return st;}
        if(!k||k==0xd8||(k>=0xd0&&k<=0xd7))fail("jpeg: unexpected standalone marker");
        if(k==1)continue;
        if(p>b.size()||b.size()-p<2)fail("jpeg: no length");
        size_t n=size_t(b[p])*256+b[p+1];
        if(n<2||n>b.size()-p)fail("jpeg: segment extent");
        if((k>=0xe0&&k<=0xef)||k==0xfe)st.app_bytes+=n+2;
        if(k==0xc0||k==0xc1||k==0xc2){
            if(n<11)fail("jpeg: short frame");
            sof=true;st.progressive|=k==0xc2;
        }
        p+=n;
        if(k!=0xda)continue;
        if(!sof||n<8||++st.scans>8192)fail("jpeg: unsupported frame/scan");
        size_t start=p;
        for(;;){
            while(p<b.size()&&b[p]!=255)++p;
            size_t marker=p;
            while(p<b.size()&&b[p]==255)++p;
            if(p==b.size())fail("jpeg: unterminated scan");
            if(b[p]==0 || (b[p]>=0xd0 && b[p]<=0xd7)){++p;continue;}
            if(marker==start)fail("jpeg: empty scan");
            span(start,marker-start);st.entropy+=marker-start;p=marker;break;
        }
    }
    fail("jpeg: missing EOI");
}
} // namespace ac::jpeg_ports
