#include "ac/xf_own_entropy.hpp"
#include <iostream>
#include <random>
#include <stdexcept>
using namespace ac::xf;
static int checks;
static void ck(bool x){if(!x)throw std::runtime_error("entropy check "+std::to_string(checks+1));++checks;}
int main(){
    std::mt19937 rng(88231);
    std::vector<Blob> cases{{},{0},{0,1,0},Blob(10000,7),Blob(256),Blob(65001),Blob(131101)};
    for(unsigned i=0;i<256;++i)cases[4][i]=uint8_t(i);
    for(auto& x:cases[5])x=(rng()%30)?0:uint8_t(rng());
    for(auto& x:cases[6])x=uint8_t(rng());
    for(int id:{3,4}) for(const auto& raw:cases){
        Blob wire, again, out{3,6}; ck(own_entropy_encode(id,raw,wire));
        ck(own_entropy_encode(id,raw,again)&&again==wire);
        ck(own_entropy_decode(id,wire,raw.size(),out)&&out==raw);
        ck(!own_entropy_decode(id,wire,raw.size()+1,out)&&out==raw);
        auto shortwire=wire; shortwire.pop_back();
        ck(!own_entropy_decode(id,shortwire,raw.size(),out)&&out==raw);
        wire.push_back(0); ck(!own_entropy_decode(id,wire,raw.size(),out)&&out==raw);
    }
    Blob wire,out{6}; ck(own_entropy_encode(3,{0,1,0},wire));
    wire.back()|=128; ck(!own_entropy_decode(3,wire,3,out)&&out==Blob{6});
    ck(!own_entropy_encode(88,{},out)&&out==Blob{6});
    ck(!own_entropy_decode(3,{},(64u<<20)+1,out)&&out==Blob{6});
    std::cout<<checks<<" native entropy checks passed\n";
}
