#include "book.hpp"

#include <algorithm>
#include <map>

namespace otx {

namespace {
void reduce_order(SymbolBook& book, decltype(SymbolBook::orders)::iterator it, uint32_t qty) {
  auto& order = it->second;
  auto& levels = order.side == Side::kBuy ? book.bids : book.asks;
  auto level = levels.find(order.price);
  level->second.quantity -= qty;
  order.qty -= qty;
  if (!order.qty) {
    if (!--level->second.count) levels.erase(level);
    book.orders.erase(it);
  }
}
}

void BookBuilder::set_snapshot_callback(SnapshotCallback callback) {
  if (callback) {
    bid_snapshot_.reserve(kSnapshotDepth);
    ask_snapshot_.reserve(kSnapshotDepth);
  }
  snapshot_callback_ = std::move(callback);
}

void BookBuilder::handle_packet(const DecodedPacket& packet) {
  if (!packet.has_message) return;
  const auto& message = packet.message;
  auto [it, inserted] = books_.try_emplace(std::string(message.symbol.view()));
  auto& book = it->second;
  if (inserted) book.symbol = it->first;
  if (apply_message(message, book)) emit_snapshot(message.event_ts_ns, book);
}

bool BookBuilder::apply_message(const MdMessage& message, SymbolBook& book) {
  switch (message.type) {
    case MessageType::kNewOrder: {
      if ((message.side != Side::kBuy && message.side != Side::kSell) ||
          message.order_type != 1 || message.quantity == 0) return false;
      auto [it, inserted] = book.orders.try_emplace(message.order_id,
          OrderState{message.side, message.price, message.quantity});
      if (!inserted) return false;
      auto& levels = message.side == Side::kBuy ? book.bids : book.asks;
      auto& level = levels[message.price];
      level.quantity += message.quantity;
      ++level.count;
      return true;
    }
    case MessageType::kCancelOrder: {
      auto it = book.orders.find(message.order_id);
      if (it == book.orders.end()) return false;
      reduce_order(book, it, it->second.qty);
      return true;
    }
    case MessageType::kTrade: {
      if (!message.quantity) return false;
      auto ask = book.orders.find(message.ask_order_id);
      uint32_t trade_qty = message.quantity;
      if (ask != book.orders.end() && ask->second.side == Side::kSell)
        reduce_order(book, ask, std::min(trade_qty, ask->second.qty));
      auto bid = book.orders.find(message.order_id);
      if (bid != book.orders.end() &&
          bid->second.side == Side::kBuy)
        reduce_order(book, bid, std::min(trade_qty, bid->second.qty));
      const bool first_trade = book.cum_volume == 0;
      book.cum_volume += trade_qty;
      book.cum_turnover += static_cast<__int128>(message.price) * trade_qty;
      if (first_trade || message.price > book.high_price) {
        book.high_price = message.price;
      }
      if (first_trade || message.price < book.low_price) {
        book.low_price = message.price;
      }
      book.last_price = message.price;
      return true;
    }
    case MessageType::kUnknown:
      return false;
  }
  return false;
}

void BookBuilder::emit_snapshot(uint64_t ts_ns, const SymbolBook& book) {
  if (!snapshot_callback_) {
    return;
  }
  auto top = [](auto it, auto end, auto& dest) {
    dest.clear();
    for (; it != end && dest.size() < kSnapshotDepth; ++it)
      dest.push_back({it->first, {it->second.quantity, it->second.count}});
  };
  top(book.bids.rbegin(), book.bids.rend(), bid_snapshot_);
  top(book.asks.begin(), book.asks.end(), ask_snapshot_);
  snapshot_callback_(ts_ns, book, bid_snapshot_, ask_snapshot_);
}

}  // namespace otx
