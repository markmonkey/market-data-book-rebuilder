#pragma once

#include <cstdint>
#include <fstream>
#include <span>
#include <string>
#include <vector>

namespace otx {

struct PcapRecord {
  uint64_t capture_ts_ns = 0;
  uint32_t orig_len = 0;
  // Borrows the reader's buffer until the next call to next().
  std::span<const uint8_t> data;
};

class PcapReader {
 public:
  explicit PcapReader(const std::string& path);

  bool good() const;
  bool failed() const { return failed_; }
  bool next(PcapRecord& record);

 private:
  const uint8_t* take(size_t length);

  std::ifstream file_;
  std::vector<uint8_t> buffer_;
  size_t begin_ = 0;
  size_t end_ = 0;
  bool valid_header_ = false;
  bool failed_ = false;
  uint32_t snaplen_ = 0;
};

}  // namespace otx
