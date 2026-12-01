#pragma once

#include <bitset>
#include <queue>
#include <unordered_map>
#include <vector>

#include "protocol.hpp"

namespace otx {

class Sequencer {
 public:
  Sequencer() = default;
  Sequencer(const Sequencer&) = delete;
  Sequencer& operator=(const Sequencer&) = delete;

  // Keeps the first valid packet for each (channel, sequence).
  // Returns false for duplicates, invalid packets, or additions after sorting.
  bool add(const DecodedPacket& packet);
  void sort_channels();
  // After sorting, each channel contributes only its next sequence to the heap.
  bool next(DecodedPacket& packet);
  size_t unique_count() const { return unique_count_; }

 private:
  static constexpr uint32_t kSequenceBlockSize = 256;

  struct Entry {
    MdMessage message;
    uint32_t sequence;
  };

  struct Channel {
    std::vector<Entry> entries;
    std::unordered_map<uint32_t, std::bitset<kSequenceBlockSize>> seen;
  };

  struct Head {
    uint64_t event_ts_ns;
    uint16_t channel_id;
    const Channel* channel;
    size_t index;
  };

  struct LaterHead {
    bool operator()(const Head& lhs, const Head& rhs) const;
  };

  using ReadyQueue = std::priority_queue<Head, std::vector<Head>, LaterHead>;
  ReadyQueue ready_;
  // Heap heads refer to channel storage throughout replay.
  std::unordered_map<uint16_t, Channel> channels_;
  size_t unique_count_ = 0;
  bool sorted_ = false;
};

}  // namespace otx
