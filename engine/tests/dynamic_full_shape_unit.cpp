#include "../src/dynamic_full_shape.hpp"
#include <iostream>
using ac::dynamic::full_shape_applicable;
int main(){
    const auto odd="in:u32:x|x:bytes:y|y:lzma2.xz.v1(level=6):out";
    const auto split="in:split:a+b|a:u32:c|c:bytes:d|b:store.v1:e|d+e:join:out";
    const auto dynamic="in:csv:a+b|a:numbers:c+d|d:delta32:e|e:zigzag:f|f:pack32:g|c+g:join:h|b+h:join:out";
    if(full_shape_applicable(odd,363098)||!full_shape_applicable(odd,363096))return 1;
    if(full_shape_applicable(split,17)||!full_shape_applicable(split,16))return 2;
    if(!full_shape_applicable(dynamic,363098))return 3; // unknown exact field sizes
    const auto prefixed="in:delta.v1(width=1):a|a:u32:b|b:bytes:out";
    if(full_shape_applicable(prefixed,32)||!full_shape_applicable(prefixed,31))return 4;
    using ac::dynamic::rle_preprocessor_only;
    if(!rle_preprocessor_only("rle.v1->stride.v1(lag=1)->cm.v1"))return 5;
    if(rle_preprocessor_only("rle.v1->store.v1")||rle_preprocessor_only("rle.v1"))return 6;
    if(!rle_preprocessor_only("in:split:a+b|a:rle.v1->cm.v1:c|b:store.v1:d|c+d:join:out"))return 7;
    if(rle_preprocessor_only("in:rle.v1:p|p:split:a+b|a:cm.v1:c|b:store.v1:d|c+d:join:out"))return 8;
    std::cout<<"Known impossible full-shape contracts rejected; unknown sizes preserved; RLE path requires mature terminal\n";
}
