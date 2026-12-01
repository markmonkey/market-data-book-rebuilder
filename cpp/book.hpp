#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

#include "protocol.hpp"

namespace otx {

struct OrderState {
  Side side = Side::kUnknown;
  int64_t price = 0;
  uint32_t qty = 0;
};

struct Level {
  uint64_t quantity = 0;
  uint64_t count = 0;
};

struct SymbolBook {
  std::map<int64_t, Level> bids, asks;
  std::string symbol;
  std::unordered_map<uint64_t, OrderState> orders;
  uint64_t cum_volume = 0;
  __int128 cum_turnover = 0;
  int64_t high_price = 0;
  int64_t low_price = 0;
  int64_t last_price = 0;
};

using PriceLevel = std::pair<int64_t, std::pair<uint64_t, uint64_t>>;
inline constexpr size_t kSnapshotDepth = 10;

class BookBuilder {
 public:
  // The price-level buffers are borrowed for the duration of the callback.
  using SnapshotCallback = std::function<void(
      uint64_t ts_ns, const SymbolBook& book,
      const std::vector<PriceLevel>& bids,
      const std::vector<PriceLevel>& asks)>;

  void handle_packet(const DecodedPacket& packet);

  void set_snapshot_callback(SnapshotCallback callback);

 private:
  // Returns true if the message materially changed book or cumulative state.
  bool apply_message(const MdMessage& message, SymbolBook& book);
  void emit_snapshot(uint64_t ts_ns, const SymbolBook& book);

  std::unordered_map<std::string, SymbolBook> books_;
  SnapshotCallback snapshot_callback_;
  std::vector<PriceLevel> bid_snapshot_, ask_snapshot_;
};

}  // namespace otx
