#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string s(reinterpret_cast<const char *>(data), size);
  if (s.size() >= 6 && s.substr(0, 6) == "CPPBUG") {
    __builtin_trap();
  }
  return 0;
}
