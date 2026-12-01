#include "protocol.hpp"

#include <bit>
#include <cstring>
#include <type_traits>

namespace otx {

namespace {

constexpr size_t kCommonHeaderSize = 25;

template <typename T>
T read_le(const uint8_t* data) {
  std::make_unsigned_t<T> value = 0;
  for (size_t i = 0; i < sizeof(T); ++i) value |= std::make_unsigned_t<T>(data[i]) << (8 * i);
  return std::bit_cast<T>(value);
}

bool parse_symbol(const uint8_t* data, MdSymbol& symbol) {
  size_t length = 0;
  while (length < sizeof(symbol.bytes) && data[length] != 0) {
    if (data[length] < 32 || data[length] > 126) return false;
    ++length;
  }
  while (length && data[length - 1] == ' ') --length;
  if (!length) return false;
  std::memcpy(symbol.bytes, data, length);
  symbol.length = static_cast<uint8_t>(length);
  return true;
}

uint16_t message_size(uint8_t msg_type) {
  switch (msg_type) {
    case 1: return 47;  // NewOrder
    case 2: return 33;  // CancelOrder
    case 4: return 61;  // Trade
  }
  return 0;
}

bool parse_message(const uint8_t* data, size_t max_len, MdMessage& message) {
  uint16_t declared_len = read_le<uint16_t>(data);
  uint16_t expected = message_size(data[2]);
  if (expected == 0 || declared_len != expected || declared_len != max_len) {
    return false;
  }

  message.type = static_cast<MessageType>(data[2]);
  message.event_ts_ns = read_le<uint64_t>(data + 9);
  if (!parse_symbol(data + 17, message.symbol)) return false;
  switch (message.type) {
    case MessageType::kNewOrder: {
      // offset 25: order_id(8), price(8), quantity(4), side(1), order_type(1)
      message.order_id = read_le<uint64_t>(data + 25);
      message.price = read_le<int64_t>(data + 33);
      message.quantity = read_le<uint32_t>(data + 41);
      message.side = static_cast<Side>(data[45]);
      message.order_type = data[46];
      if (message.order_type != 1 || !message.quantity ||
          (message.side != Side::kBuy && message.side != Side::kSell)) return false;
      break;
    }
    case MessageType::kCancelOrder: {
      // offset 25: order_id(8)
      message.order_id = read_le<uint64_t>(data + 25);
      break;
    }
    case MessageType::kTrade: {
      // offset 25: bid_order_id(8), ask_order_id(8), price(8), quantity(4), execution_id(8)
      message.order_id = read_le<uint64_t>(data + 25);
      message.ask_order_id = read_le<uint64_t>(data + 33);
      message.price = read_le<int64_t>(data + 41);
      message.quantity = read_le<uint32_t>(data + 49);
      if (!message.quantity) return false;
      break;
    }
    default:
      return false;
  }

  return true;
}

}  // namespace

bool decode_udp_payload(std::span<const uint8_t> frame, const uint8_t*& payload, size_t& payload_len) {
  payload = nullptr;
  payload_len = 0;
  constexpr size_t kEthernetHeader = 14;
  constexpr size_t kVlanTag = 4;
  constexpr size_t kMinIpHeader = 20;
  constexpr size_t kUdpHeader = 8;
  if (frame.size() < kEthernetHeader) return false;

  const auto read_be16 = [&](size_t offset) {
    return (uint16_t(frame[offset]) << 8) | frame[offset + 1];
  };
  auto ether_type = read_be16(12);
  size_t ip_offset = kEthernetHeader;
  while (ether_type == 0x8100 || ether_type == 0x88a8) {
    if (frame.size() - ip_offset < kVlanTag) return false;
    ether_type = read_be16(ip_offset + 2);
    ip_offset += kVlanTag;
  }
  if (ether_type != 0x0800 || frame.size() - ip_offset < kMinIpHeader) return false;

  const uint8_t version_ihl = frame[ip_offset];
  const uint8_t version = version_ihl >> 4;
  const size_t ihl = static_cast<size_t>(version_ihl & 0x0F) * 4;
  if (version != 4 || ihl < kMinIpHeader || frame[ip_offset + 9] != 17) {
    return false;
  }
  const size_t ip_length = read_be16(ip_offset + 2);
  const auto fragment = read_be16(ip_offset + 6);
  if (ip_length < ihl + kUdpHeader || ip_length > frame.size() - ip_offset ||
      (fragment & 0x3fff)) return false;
  const size_t udp_offset = ip_offset + ihl;
  const size_t udp_length = read_be16(udp_offset + 4);
  if (udp_length < kUdpHeader || udp_length > ip_length - ihl) {
    return false;
  }

  payload = frame.data() + udp_offset + kUdpHeader;
  payload_len = udp_length - kUdpHeader;
  return true;
}

bool parse_md_packet(const uint8_t* payload, size_t payload_len, DecodedPacket& packet) {
  packet = {};
  if (payload_len < kCommonHeaderSize) {
    return false;
  }

  packet.header.channel_id = read_le<uint16_t>(payload + 3);
  packet.header.sequence = read_le<uint32_t>(payload + 5);

  if (!parse_message(payload, payload_len, packet.message)) {
    return false;
  }
  packet.has_message = true;
  return packet.has_message;
}

}  // namespace otx
