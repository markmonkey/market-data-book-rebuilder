#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "book.hpp"
#include "protocol.hpp"
#include "sequencer.hpp"
#include "snapshot_writer.hpp"

namespace {

// Build a valid NewOrder message (47 bytes: 25 common + 22 type-specific)
std::vector<uint8_t> make_add_message(uint16_t channel_id, uint32_t sequence,
                                       uint64_t event_ts_ns, const char* symbol,
                                       uint64_t order_id, int64_t price, uint32_t qty,
                                       uint8_t side, uint8_t order_type) {
  std::vector<uint8_t> msg(47, 0);
  auto write16 = [&](size_t offset, uint16_t v) { std::memcpy(msg.data() + offset, &v, 2); };
  auto write32 = [&](size_t offset, uint32_t v) { std::memcpy(msg.data() + offset, &v, 4); };
  auto write64 = [&](size_t offset, uint64_t v) { std::memcpy(msg.data() + offset, &v, 8); };
  auto write64s = [&](size_t offset, int64_t v) { std::memcpy(msg.data() + offset, &v, 8); };

  write16(0, 47);     // msg_len
  msg[2] = 1;         // msg_type = NewOrder
  write16(3, channel_id);
  write32(5, sequence);
  write64(9, event_ts_ns);
  std::memcpy(msg.data() + 17, symbol, std::strlen(symbol));  // symbol at offset 17
  write64(25, order_id);
  write64s(33, price);
  write32(41, qty);
  msg[45] = side;
  msg[46] = order_type;
  return msg;
}

std::vector<uint8_t> make_cancel_message(uint16_t channel_id, uint32_t sequence,
                                          uint64_t event_ts_ns, const char* symbol,
                                          uint64_t order_id) {
  std::vector<uint8_t> msg(33, 0);
  auto write16 = [&](size_t offset, uint16_t v) { std::memcpy(msg.data() + offset, &v, 2); };
  auto write32 = [&](size_t offset, uint32_t v) { std::memcpy(msg.data() + offset, &v, 4); };
  auto write64 = [&](size_t offset, uint64_t v) { std::memcpy(msg.data() + offset, &v, 8); };

  write16(0, 33);
  msg[2] = 2;  // CancelOrder
  write16(3, channel_id);
  write32(5, sequence);
  write64(9, event_ts_ns);
  std::memcpy(msg.data() + 17, symbol, std::strlen(symbol));
  write64(25, order_id);
  return msg;
}

std::vector<uint8_t> make_trade_message(uint16_t channel_id, uint32_t sequence,
                                         uint64_t event_ts_ns, const char* symbol,
                                         uint64_t bid_id, uint64_t ask_id,
                                         int64_t price, uint32_t qty, uint64_t exec_id) {
  std::vector<uint8_t> msg(61, 0);
  auto write16 = [&](size_t offset, uint16_t v) { std::memcpy(msg.data() + offset, &v, 2); };
  auto write32 = [&](size_t offset, uint32_t v) { std::memcpy(msg.data() + offset, &v, 4); };
  auto write64 = [&](size_t offset, uint64_t v) { std::memcpy(msg.data() + offset, &v, 8); };
  auto write64s = [&](size_t offset, int64_t v) { std::memcpy(msg.data() + offset, &v, 8); };

  write16(0, 61);
  msg[2] = 4;  // Trade
  write16(3, channel_id);
  write32(5, sequence);
  write64(9, event_ts_ns);
  std::memcpy(msg.data() + 17, symbol, std::strlen(symbol));
  write64(25, bid_id);
  write64(33, ask_id);
  write64s(41, price);
  write32(49, qty);
  write64(53, exec_id);
  return msg;
}

std::vector<uint8_t> make_udp_frame(const std::vector<uint8_t>& payload,
                                     const std::vector<uint16_t>& vlan_tpids,
                                     uint8_t ip_options_bytes = 0,
                                     uint16_t frag_field = 0,
                                     size_t ip_padding = 0) {
  std::vector<uint8_t> frame(12, 0);  // dst + src MAC
  auto push_be16 = [&](uint16_t v) {
    frame.push_back(static_cast<uint8_t>(v >> 8));
    frame.push_back(static_cast<uint8_t>(v & 0xff));
  };
  for (uint16_t tpid : vlan_tpids) {
    push_be16(tpid);
    push_be16(0x0064);  // VLAN ID 100
  }
  push_be16(0x0800);  // IPv4

  const size_t ihl = 20 + ip_options_bytes;
  const size_t udp_len = 8 + payload.size();
  const size_t ip_len = ihl + udp_len + ip_padding;
  const size_t ip_start = frame.size();
  frame.resize(ip_start + ihl, 0);
  frame[ip_start] = static_cast<uint8_t>(0x40 | (ihl / 4));
  frame[ip_start + 2] = static_cast<uint8_t>(ip_len >> 8);
  frame[ip_start + 3] = static_cast<uint8_t>(ip_len & 0xff);
  frame[ip_start + 6] = static_cast<uint8_t>(frag_field >> 8);
  frame[ip_start + 7] = static_cast<uint8_t>(frag_field & 0xff);
  frame[ip_start + 9] = 17;  // UDP

  push_be16(1000);
  push_be16(2000);
  push_be16(static_cast<uint16_t>(udp_len));
  push_be16(0);
  frame.insert(frame.end(), payload.begin(), payload.end());
  frame.insert(frame.end(), ip_padding, 0);
  return frame;
}

// Build a UDP payload containing one message
std::vector<uint8_t> make_payload() {
  return make_add_message(101, 7, 1500000000ULL, "ALFA", 42, 123450, 900, 1, 1);
}

size_t g_row_count = 0;

void test_callback(uint64_t /*ts_ns*/, const otx::SymbolBook& /*book*/,
                   const std::vector<otx::PriceLevel>& /*bids*/,
                   const std::vector<otx::PriceLevel>& /*asks*/) {
  ++g_row_count;
}

otx::DecodedPacket decode_checked(const std::vector<uint8_t>& raw) {
  otx::DecodedPacket packet;
  const bool ok = otx::parse_md_packet(raw.data(), raw.size(), packet);
  assert(ok && packet.has_message);
  return packet;
}

void test_udp_envelope_decoding() {
  const auto payload = make_payload();
  const uint8_t* out = nullptr;
  size_t out_len = 0;

  // Plain IPv4 + UDP
  const auto plain = make_udp_frame(payload, {});
  assert(otx::decode_udp_payload(plain, out, out_len));
  assert(out_len == payload.size() && std::memcmp(out, payload.data(), out_len) == 0);

  // Single 802.1Q VLAN tag + IPv4 options + IP trailing padding
  const auto vlan = make_udp_frame(payload, {0x8100}, 4, 0x4000, 2);
  assert(otx::decode_udp_payload(vlan, out, out_len));
  assert(out_len == payload.size() && std::memcmp(out, payload.data(), out_len) == 0);

  // QinQ double VLAN tag
  const auto qinq = make_udp_frame(payload, {0x88a8, 0x8100});
  assert(otx::decode_udp_payload(qinq, out, out_len));
  assert(out_len == payload.size() && std::memcmp(out, payload.data(), out_len) == 0);

  // Fragmented IPv4 rejected (MF flag and non-zero offset)
  assert(!otx::decode_udp_payload(make_udp_frame(payload, {}, 0, 0x2000), out, out_len));
  assert(!otx::decode_udp_payload(make_udp_frame(payload, {}, 0, 0x0008), out, out_len));
}

void test_sequencer_dedup_order_and_ties() {
  otx::Sequencer seq;

  // Channel 2 arrives first with later timestamp; channel 1 has clock rollback and duplicate.
  assert(seq.add(decode_checked(make_add_message(2, 1, 200, "B", 10, 100, 5, 1, 1))));
  assert(seq.add(decode_checked(make_add_message(1, 2, 100, "A", 2, 100, 5, 1, 1))));
  assert(seq.add(decode_checked(make_add_message(1, 1, 200, "A", 1, 100, 5, 1, 1))));
  // Duplicate (channel=1, seq=1) with different payload must be ignored.
  assert(!seq.add(decode_checked(make_add_message(1, 1, 999, "Z", 99, 999, 99, 1, 1))));
  // Sparse high sequence near uint32_t max.
  assert(seq.add(decode_checked(make_add_message(1, 4000000000U, 300, "A", 3, 100, 5, 1, 1))));
  assert(!seq.add(decode_checked(make_add_message(1, 4000000000U, 301, "A", 4, 100, 5, 1, 1))));
  assert(seq.unique_count() == 4);

  seq.sort_channels();
  // Adding after sort_channels() must be rejected.
  assert(!seq.add(decode_checked(make_add_message(3, 1, 1, "C", 5, 100, 5, 1, 1))));

  // Expected order:
  // 1) ch=1 seq=1 ts=200 (ties ch=2 ts=200 -> lower channel_id wins)
  // 2) ch=1 seq=2 ts=100 (clock rollback in ch=1, now head ts=100 < ch=2 ts=200)
  // 3) ch=2 seq=1 ts=200
  // 4) ch=1 seq=4000000000 ts=300
  otx::DecodedPacket p;
  assert(seq.next(p) && p.header.channel_id == 1 && p.header.sequence == 1 && p.message.order_id == 1);
  assert(seq.next(p) && p.header.channel_id == 1 && p.header.sequence == 2 && p.message.order_id == 2);
  assert(seq.next(p) && p.header.channel_id == 2 && p.header.sequence == 1 && p.message.order_id == 10);
  assert(seq.next(p) && p.header.channel_id == 1 && p.header.sequence == 4000000000U);
  assert(!seq.next(p));
}

void test_book_incremental_levels_and_trades() {
  otx::BookBuilder builder;
  size_t snapshots = 0;
  std::vector<otx::PriceLevel> last_bids, last_asks;
  uint64_t last_vol = 0;
  __int128 last_turnover = 0;

  builder.set_snapshot_callback([&](uint64_t, const otx::SymbolBook& book,
                                    const std::vector<otx::PriceLevel>& bids,
                                    const std::vector<otx::PriceLevel>& asks) {
    ++snapshots;
    last_bids = bids;
    last_asks = asks;
    last_vol = book.cum_volume;
    last_turnover = book.cum_turnover;
  });

  builder.handle_packet(decode_checked(make_add_message(1, 1, 1, "TEST", 1, 100, 10, 1, 1)));
  builder.handle_packet(decode_checked(make_add_message(1, 2, 2, "TEST", 2, 100, 20, 1, 1)));
  assert(snapshots == 2 && last_bids.size() == 1);
  assert(last_bids[0].first == 100 && last_bids[0].second.first == 30 && last_bids[0].second.second == 2);

  // Duplicate active order_id does not mutate or emit snapshot.
  builder.handle_packet(decode_checked(make_add_message(1, 3, 3, "TEST", 1, 200, 50, 1, 1)));
  assert(snapshots == 2);

  // Partial fill order 1 by 4 -> remaining 6, level qty 26, count 2.
  builder.handle_packet(decode_checked(make_trade_message(1, 4, 4, "TEST", 1, 999, 100, 4, 1)));
  assert(snapshots == 3 && last_bids[0].second.first == 26 && last_bids[0].second.second == 2);
  assert(last_vol == 4 && last_turnover == 400);

  // Cancel order 2 -> level qty 6, count 1.
  builder.handle_packet(decode_checked(make_cancel_message(1, 5, 5, "TEST", 2)));
  assert(snapshots == 4 && last_bids[0].second.first == 6 && last_bids[0].second.second == 1);

  // Unknown cancel emits no snapshot.
  builder.handle_packet(decode_checked(make_cancel_message(1, 6, 6, "TEST", 2)));
  assert(snapshots == 4);

  // Overfill order 1 with trade qty 10 -> order removed, level erased, cum_volume += 10.
  builder.handle_packet(decode_checked(make_trade_message(1, 7, 7, "TEST", 1, 998, 100, 10, 2)));
  assert(snapshots == 5 && last_bids.empty() && last_asks.empty());
  assert(last_vol == 14 && last_turnover == 1400);
}

}  // namespace

int main() {
  auto payload = make_payload();

  otx::DecodedPacket packet;
  assert(otx::parse_md_packet(payload.data(), payload.size(), packet));
  assert(packet.header.channel_id == 101);
  assert(packet.header.sequence == 7);
  assert(packet.has_message);
  assert(packet.message.symbol == "ALFA");
  assert(packet.message.order_id == 42);
  assert(packet.message.quantity == 900);
  assert(packet.message.type == otx::MessageType::kNewOrder);

  otx::BookBuilder builder;
  builder.set_snapshot_callback(test_callback);
  builder.handle_packet(packet);
  assert(g_row_count > 0);

  // Test SnapshotWriter produces output cleanly
  {
    otx::SnapshotWriter writer("test_output.csv");
    assert(writer.good());
    assert(writer.finish());
  }
  std::remove("test_output.csv");

  test_udp_envelope_decoding();
  test_sequencer_dedup_order_and_ties();
  test_book_incremental_levels_and_trades();

  return 0;
}
