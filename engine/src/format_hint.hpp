#pragma once

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string_view>


namespace ac::format_hint {

using View = std::string_view;
struct Plan {
    View kind;
    size_t offset=0, length=0, width=1, scalar=1;
};
inline uint32_t le(View x,size_t i,unsigned n) {
    if (i>x.size() || n>x.size()-i || n>4) throw std::invalid_argument("bounds");
    uint32_t v=0;
    for(unsigned j=0;j<n;j++) v|=uint32_t(uint8_t(x[i+j]))<<(8*j);
    return v;
}
inline Plan inspect(View x) {
    auto n=x.size();
    if(n<64) return {"short"};
    if(x.starts_with("PK\003\004") || x.starts_with("\x89PNG\r\n\x1a\n") ||
       x.starts_with("\xff\xd8\xff") || x.starts_with("\x1f\x8b") ||
       x.starts_with("\x28\xb5\x2f\xfd") || x.starts_with("7z\xbc\xaf\x27\x1c") ||
       x.starts_with("OggS") || x.starts_with("fLaC") || x.substr(4,4)=="ftyp" ||
       x.substr(8,4)=="WEBP") return {"packed"};
    if(x.starts_with("MZ") || x.starts_with("\x7f" "ELF")) return {"executable"};
    if(x.starts_with("%PDF-")) return {"pdf"};
    if(x.starts_with("SQLite format 3")) return {"sqlite"};
    if(x.starts_with("RIFF") && x.substr(8,4)=="WAVE") {
        size_t end=size_t(le(x,4,4))+8,w=0,scalar=1;
        end=std::min(end,n); // input may be a prefix of a larger file
        for(size_t p=12;p+8<=end && p<65536;) {
            auto id=x.substr(p,4);
            size_t z=le(x,p+4,4);
            p+=8;
            if(id=="data" && w && z%w==0)
                return {"wav",p,std::min(z,end-p),w,scalar};
            if(z>end-p) break;
            if(id=="fmt " && z>=16) {
                auto fmt=le(x,p,2),channels=le(x,p+2,2),bits=le(x,p+14,2);
                w=le(x,p+12,2); scalar=bits/8;
                if(!((fmt==1 && (bits==8||bits==16||bits==24||bits==32)) ||
                     (fmt==3 && (bits==32||bits==64))) ||
                     channels==0 || w>32 || w!=channels*bits/8) break;
            }

            p+=z+(z&1);
        }
        return {"wav-other"};
    }
    if(x.starts_with("BM")) {
        size_t off=le(x,10,4),dib=le(x,14,4),cols=le(x,18,4),rows=le(x,22,4);
        auto bits=le(x,28,2);
        if((bits==24||bits==32) && dib>=40 && off>=14+dib && off<n &&
           le(x,26,2)==1 && le(x,30,4)==0 && cols && cols<=0x7fffffff && rows) {
            if(rows>0x7fffffff) rows=(1ULL<<32)-rows;
            size_t line=cols*(bits/8);
            if(line%4==0) return {"bmp",off,std::min(n-off,rows*line),bits/8};
        }
        return {"bmp-other"};
    }
    if(x.starts_with("\x93NUMPY")) {
        size_t ver=le(x,6,1),k=ver==1?2:4,h=8+k+le(x,8,k);
        if(ver>=1 && ver<=3 && h<=n && h<=65536) {
            auto hdr=x.substr(8+k,h-8-k);
            auto pos=hdr.find("'descr': '");
            if(pos!=View::npos && pos+13<hdr.size()){
                auto d=hdr.substr(pos+10,4);
                size_t w=d[2]-'0';
                if((d[0]=='<'||d[0]=='>') && View("iuf").find(d[1])!=View::npos &&
                   d[3]=='\'' && (w==2||w==4||w==8))
                    return {"npy",h,n-h,w,w};
            }
        }
        return {"npy-other"};
    }
    return {"unknown"};
}
} // namespace ac::format_hint
