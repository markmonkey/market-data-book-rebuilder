#include "snapshot_writer.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>

namespace otx {

namespace {
constexpr size_t kBufferSize = 512 * 1024;
}  // namespace

SnapshotWriter::SnapshotWriter(const std::string& path)
    : file_(path, std::ios::binary), buffer_(kBufferSize) {
  if (file_) write_header();
}

SnapshotWriter::~SnapshotWriter() {
  if (file_.is_open()) finish();
}

bool SnapshotWriter::good() const { return file_.good(); }

bool SnapshotWriter::finish() {
  if (file_.is_open()) {
    flush_buffer();
    file_.close();
  }
  return !file_.fail();
}

size_t SnapshotWriter::row_count() const { return row_count_; }

void SnapshotWriter::flush_buffer() {
  if (!used_) return;
  file_.write(buffer_.data(), used_);
  used_ = 0;
}

void SnapshotWriter::append(char c) {
  if (used_ == buffer_.size()) flush_buffer();
  buffer_[used_++] = c;
}

void SnapshotWriter::append(std::string_view text) {
  while (!text.empty()) {
    if (used_ == buffer_.size()) flush_buffer();
    const size_t length = std::min(text.size(), buffer_.size() - used_);
    std::memcpy(buffer_.data() + used_, text.data(), length);
    used_ += length;
    text.remove_prefix(length);
  }
}

template <typename Integer>
void SnapshotWriter::append_integer(Integer value) {
  // digits10 excludes the leading digit at the type's limit and the sign.
  constexpr size_t max_chars = std::numeric_limits<Integer>::digits10 + 2;
  if (buffer_.size() - used_ < max_chars) flush_buffer();
  char* begin = buffer_.data() + used_;
  const auto result = std::to_chars(begin, begin + max_chars, value);
  used_ += static_cast<size_t>(result.ptr - begin);
}

void SnapshotWriter::write_header() {
  append("time,ts_ns,symbol");
  for (std::string_view side : {"ask", "bid"}) {
    for (size_t i = 1; i <= kSnapshotDepth; ++i) {
      for (std::string_view suffix : {"_price", "_qty", "_orders"}) {
        append(',');
        append(side);
        append_integer(i);
        append(suffix);
      }
    }
  }
  append(",cum_volume,cum_turnover,high_price,low_price,last_price\n");
}

void SnapshotWriter::write_time(uint64_t ts_ns) {
  const auto seconds = static_cast<std::time_t>(ts_ns / 1000000000ULL);
  if (seconds != cached_second_) {
    std::tm utc{};
    if (!gmtime_r(&seconds, &utc) ||
        !(time_prefix_length_ = std::strftime(time_prefix_.data(), time_prefix_.size(),
                                             "%Y%m%d %H:%M:%S", &utc))) {
      file_.setstate(std::ios::failbit);
      return;
    }
    cached_second_ = seconds;
  }

  append({time_prefix_.data(), time_prefix_length_});
  const auto ms = (ts_ns / 1000000ULL) % 1000;
  const char suffix[] = {'.', char('0' + ms / 100), char('0' + ms / 10 % 10),
                         char('0' + ms % 10)};
  append({suffix, sizeof(suffix)});
}

void SnapshotWriter::write_symbol(std::string_view symbol) {
  if (symbol.find_first_of(",\"") == std::string_view::npos) {
    append(symbol);
    return;
  }
  append('"');
  for (char c : symbol) {
    if (c == '"') append('"');
    append(c);
  }
  append('"');
}

void SnapshotWriter::write_levels(const std::vector<PriceLevel>& levels) {
  const size_t count = std::min(levels.size(), kSnapshotDepth);
  for (size_t i = 0; i < count; ++i) {
    const auto& [price, totals] = levels[i];
    append(',');
    append_integer(price);
    append(',');
    append_integer(totals.first);
    append(',');
    append_integer(totals.second);
  }
  for (size_t i = count; i < kSnapshotDepth; ++i) append(",,,");
}

void SnapshotWriter::write_turnover(__int128 value) {
  if (value >= std::numeric_limits<int64_t>::min() &&
      value <= std::numeric_limits<int64_t>::max()) {
    append_integer(static_cast<int64_t>(value));
    return;
  }

  // The standard to_chars integer overloads don't cover __int128.
  char digits[40];
  char* end = digits + sizeof(digits);
  char* start = end;
  const bool negative = value < 0;
  do {
    const int digit = static_cast<int>(value % 10);
    *--start = static_cast<char>('0' + (negative ? -digit : digit));
    value /= 10;
  } while (value);
  if (negative) *--start = '-';
  append({start, static_cast<size_t>(end - start)});
}

void SnapshotWriter::write_snapshot(
    uint64_t ts_ns,
    const SymbolBook& book,
    const std::vector<PriceLevel>& bids,
    const std::vector<PriceLevel>& asks) {
  write_time(ts_ns);
  append(',');
  append_integer(ts_ns);
  append(',');
  write_symbol(book.symbol);
  write_levels(asks);
  write_levels(bids);
  append(',');
  append_integer(book.cum_volume);
  append(',');
  write_turnover(book.cum_turnover);
  if (book.cum_volume) {
    append(',');
    append_integer(book.high_price);
    append(',');
    append_integer(book.low_price);
    append(',');
    append_integer(book.last_price);
  } else {
    append(",,,");
  }
  append('\n');
  ++row_count_;
}

BookBuilder::SnapshotCallback SnapshotWriter::make_callback() {
  return [this](uint64_t ts_ns, const SymbolBook& book,
                const std::vector<PriceLevel>& bids,
                const std::vector<PriceLevel>& asks) {
    write_snapshot(ts_ns, book, bids, asks);
  };
}

}  // namespace otx
