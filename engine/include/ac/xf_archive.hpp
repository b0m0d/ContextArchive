#pragma once
#include <vector>
#include <string>
namespace ac::xf {
int dispatch(const std::string& cmd,const std::vector<std::string>& args); // -1 when legacy CLI owns command
}
