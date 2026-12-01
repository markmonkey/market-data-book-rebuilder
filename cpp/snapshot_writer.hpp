#pragma once

#include <array>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "book.hpp"

namespace otx {

class SnapshotWriter {
 public:
  explicit SnapshotWriter(const std::string& path);
  ~SnapshotWriter();

  bool good() const;
  bool finish();
  size_t row_count() const;

  void write_snapshot(
      uint64_t ts_ns,
      const SymbolBook& book,
      const std::vector<PriceLevel>& bids,
      const std::vector<PriceLevel>& asks);

  BookBuilder::SnapshotCallback make_callback();

 private:
  void write_header();
  void write_time(uint64_t ts_ns);
  void write_symbol(std::string_view symbol);
  void write_levels(const std::vector<PriceLevel>& levels);
  void write_turnover(__int128 value);
  void flush_buffer();
  void append(char c);
  void append(std::string_view text);

  template <typename Integer>
  void append_integer(Integer value);

  std::ofstream file_;
  std::vector<char> buffer_;
  size_t used_ = 0;
  size_t row_count_ = 0;
  std::time_t cached_second_ = -1;
  std::array<char, 32> time_prefix_;
  size_t time_prefix_length_ = 0;
};

}  // namespace otx
