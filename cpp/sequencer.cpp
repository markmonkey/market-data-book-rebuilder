#include "sequencer.hpp"

#include <algorithm>
#include <tuple>
#include <utility>

namespace otx {

bool Sequencer::LaterHead::operator()(const Head& lhs, const Head& rhs) const {
  return std::tie(lhs.event_ts_ns, lhs.channel_id) >
         std::tie(rhs.event_ts_ns, rhs.channel_id);
}

bool Sequencer::add(const DecodedPacket& packet) {
  if (sorted_ || !packet.has_message) return false;

  const auto [channel_id, sequence] = packet.header;
  auto& channel = channels_[channel_id];
  auto& block = channel.seen[sequence / kSequenceBlockSize];
  const auto offset = sequence % kSequenceBlockSize;
  if (block.test(offset)) return false;

  channel.entries.push_back({packet.message, sequence});
  block.set(offset);
  ++unique_count_;
  return true;
}

void Sequencer::sort_channels() {
  if (sorted_) return;

  std::vector<Head> heads;
  heads.reserve(channels_.size());
  for (auto& [id, channel] : channels_) {
    auto& entries = channel.entries;
    if (entries.empty()) continue;
    std::ranges::sort(entries, {}, &Entry::sequence);
    heads.push_back({entries.front().message.event_ts_ns, id, &channel, 0});
  }
  ready_ = ReadyQueue(LaterHead{}, std::move(heads));
  for (auto& [id, channel] : channels_) {
    decltype(channel.seen){}.swap(channel.seen);
  }
  sorted_ = true;
}

bool Sequencer::next(DecodedPacket& packet) {
  if (ready_.empty()) return false;

  auto head = ready_.top();
  ready_.pop();
  const auto& entries = head.channel->entries;
  const auto& entry = entries[head.index];
  packet = {{head.channel_id, entry.sequence}, entry.message, true};

  if (++head.index < entries.size()) {
    head.event_ts_ns = entries[head.index].message.event_ts_ns;
    ready_.push(head);
  }
  return true;
}

}  // namespace otx
