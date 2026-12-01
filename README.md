# Market Data Replay & L3 Order Book Rebuilder

A C++20 market-data cleaning and order book reconstruction engine that ingests raw little-endian PCAP captures of redundant A/B UDP multicast feeds, performs per-channel deduplication and cross-channel event-time ordering, and emits deterministic top-10 L2 order book snapshots with cumulative trade statistics.

## Architecture

```text
PCAP (Ethernet II / VLAN / IPv4 / UDP)
  │  Batched reader + framing & truncation checks (cpp/pcap.*)
  ▼
Protocol Decoder (cpp/protocol.*)
  │  802.1Q / QinQ VLAN, IPv4 options, UDP length checks, compact records
  ▼
Feed Cleaner & Sequencer (cpp/sequencer.*)
  │  Chunked bitset dedup by (channel_id, sequence)
  │  Per-channel sort + K-way min-heap merge by (event_ts_ns, channel_id, sequence)
  ▼
L3 Order Book Builder (cpp/book.*)
  │  Per-symbol resting order map + incremental price-level aggregation
  │  Partial/full fills, cancels, IOC filtering, 128-bit cumulative turnover
  ▼
Snapshot Writer (cpp/snapshot_writer.*)
     Buffered I/O + std::to_chars formatting + UTC per-second timestamp cache
```

## Key Design Points

- **Dual-line A/B deduplication without watermark loss**: Uses per-channel chunked bitsets keyed on `(channel_id, sequence)` so late first arrivals (out-of-order packets with sequence numbers below the channel high watermark) are preserved instead of dropped.
- **Deterministic cross-channel ordering**: Sorts unique records per channel and merges across channels via a min-heap ordered by `(event_ts_ns, channel_id, sequence)`, resolving inter-channel network jitter and equal-timestamp bursts cleanly.
- **Incremental price-level maintenance**: Updates affected bid/ask levels in place on `NewOrder`, `CancelOrder`, and `Trade` events rather than rescanning resting orders on every tick.
- **Zero-allocation hot-path formatting**: Combines a large user-space write buffer, `std::to_chars` integer conversion, and a cached `YYYYMMDD HH:MM:SS` UTC prefix for fast 68-column CSV serialization.
- **Strict container & protocol validation**: Rejects truncated PCAP headers/records, non-Ethernet link types, IPv4 fragments, truncated UDP payloads, invalid symbols, and aliased `--input`/`--output` paths.

## Performance Profile

Measured on a 300 MB dual-line PCAP capture (2.75M PCAP records, 10 channels, 30 symbols, ~15% per-line loss, 1.59M reconstructed top-10 snapshots):

| Environment | End-to-End Wall Time | Peak RSS |
| --- | --- | --- |
| GCC 16.2 (`-O2 -std=c++20`, macOS arm64) | ~1.04 s | ~173 MiB |
| Apple Clang 21 (`-O2 -std=c++20`, macOS arm64) | ~1.18 s | ~173 MiB |
| GCC 13.3 (`-O2 -std=c++20`, Linux Ubuntu 24.04) | ~1.20 s | ~174 MiB |

Verified with `-Wall -Wextra` zero warnings, Valgrind memcheck (`0 errors`, `0 bytes in use at exit`), and ASan + UBSan.

## Wire Protocol & Output Format

- **Input**: Classic little-endian PCAP containing Ethernet II (optional 802.1Q / QinQ VLAN) + IPv4 + UDP frames, one market-data message per UDP payload (`NewOrder = 1` / 47B, `CancelOrder = 2` / 33B, `Trade = 4` / 61B; little-endian integers, 4 implied decimal places on prices).
- **Output CSV**: 68 columns per snapshot:
  `time,ts_ns,symbol,ask1_price,ask1_qty,ask1_orders,...,ask10_orders,bid1_price,bid1_qty,bid1_orders,...,bid10_orders,cum_volume,cum_turnover,high_price,low_price,last_price`

## Build, Test & Run

Requires a C++20 compiler (GCC 13+ or Clang 16+) and Python 3 for the synthetic end-to-end test suite.

```bash
# Build the replay binary
make build

# Run C++ unit tests and 49 synthetic PCAP end-to-end tests
make test

# Run replay on a PCAP capture (optional --stats prints stage timings)
./bin/build-book --input path/to/capture.pcap --output snapshots.csv --stats
```

## Project Layout

- `cpp/pcap.{hpp,cpp}` — Buffered PCAP container reader and boundary checks
- `cpp/protocol.{hpp,cpp}` — Ethernet/VLAN/IPv4/UDP and binary market-data decoders
- `cpp/sequencer.{hpp,cpp}` — Chunked-bitset A/B deduplicator and K-way merge sequencer
- `cpp/book.{hpp,cpp}` — Incremental L3 order book and trade statistics engine
- `cpp/snapshot_writer.{hpp,cpp}` — Buffered CSV snapshot serializer
- `cpp/main.cpp` — CLI entry point and stage timing instrumentation
- `tests/test_protocol.cpp` — C++ unit tests for framing, sequencing, and order book state
- `tests/test_replay.py` — 49 black-box synthetic PCAP end-to-end tests
