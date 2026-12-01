#include "pcap.hpp"

#include <cstring>

namespace otx {
namespace {
constexpr size_t kBufferSize = 1024 * 1024;

uint32_t le32(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
}

PcapReader::PcapReader(const std::string& path)
    : file_(path, std::ios::binary), buffer_(kBufferSize) {
  const auto* header = take(24);
  if (!header) return;
  snaplen_ = le32(header + 16);
  valid_header_ = le32(header) == 0xa1b2c3d4 && le32(header + 4) == 0x00040002 &&
                  snaplen_ != 0 && le32(header + 20) == 1;
}

bool PcapReader::good() const { return valid_header_ && !failed_; }

const uint8_t* PcapReader::take(size_t length) {
  if (end_ - begin_ < length && file_) {
    const size_t remaining = end_ - begin_;
    std::memmove(buffer_.data(), buffer_.data() + begin_, remaining);
    begin_ = 0;
    file_.read(reinterpret_cast<char*>(buffer_.data() + remaining), buffer_.size() - remaining);
    end_ = remaining + static_cast<size_t>(file_.gcount());
  }
  if (end_ - begin_ < length) return nullptr;
  const auto* bytes = buffer_.data() + begin_;
  begin_ += length;
  return bytes;
}

bool PcapReader::next(PcapRecord& record) {
  if (!good()) return false;
  const auto* header = take(16);
  if (!header) {
    failed_ = begin_ != end_ || !file_.eof() || file_.bad();
    return false;
  }
  const auto length = le32(header + 8);
  const auto orig_len = le32(header + 12);
  // Even a maximum-sized IPv4 packet and Ethernet header fit well under 1 MiB.
  if (length > snaplen_ || length > orig_len || length > buffer_.size()) {
    failed_ = true;
    return false;
  }
  const auto capture_ts_ns = uint64_t(le32(header)) * 1000000000 +
                             uint64_t(le32(header + 4)) * 1000;
  const auto* data = take(length);
  if (!data) {
    failed_ = true;
    return false;
  }
  record = {capture_ts_ns, orig_len, {data, length}};
  return true;
}
}  // namespace otx
