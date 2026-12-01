#include <chrono>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>

#include "book.hpp"
#include "pcap.hpp"
#include "protocol.hpp"
#include "sequencer.hpp"
#include "snapshot_writer.hpp"

namespace {

struct Options {
  std::string input_path;
  std::string output_path;
  bool stats = false;
};

bool parse_args(int argc, char** argv, Options& options) {
  for (int i = 1; i < argc; ++i) {
    std::string_view arg = argv[i];
    if (arg == "--input" && i + 1 < argc) {
      options.input_path = argv[++i];
    } else if (arg == "--output" && i + 1 < argc) {
      options.output_path = argv[++i];
    } else if (arg == "--stats") {
      options.stats = true;
    } else {
      return false;
    }
  }
  return !options.input_path.empty() && !options.output_path.empty();
}

}  // namespace

int main(int argc, char** argv) {
  using Clock = std::chrono::steady_clock;
  Options options;
  if (!parse_args(argc, argv, options)) {
    std::cerr << "usage: build-book --input input.pcap --output output.csv [--stats]\n";
    return 1;
  }

  std::error_code path_error;
  if (std::filesystem::equivalent(options.input_path, options.output_path, path_error)) {
    std::cerr << "input and output refer to the same file\n";
    return 1;
  }
  const auto start = Clock::now();
  otx::PcapReader reader(options.input_path);
  if (!reader.good()) {
    std::cerr << "failed to open pcap: " << options.input_path << '\n';
    return 1;
  }

  otx::PcapRecord record;
  size_t packet_count = 0;
  size_t decoded_count = 0;

  otx::Sequencer sequencer;
  otx::DecodedPacket packet;
  while (reader.next(record)) {
    ++packet_count;

    const uint8_t* payload = nullptr;
    size_t payload_len = 0;
    if (!otx::decode_udp_payload(record.data, payload, payload_len)) {
      continue;
    }

    if (!otx::parse_md_packet(payload, payload_len, packet)) {
      continue;
    }

    ++decoded_count;
    sequencer.add(packet);
  }

  if (reader.failed()) {
    std::cerr << "invalid or truncated PCAP record\n";
    return 1;
  }
  const auto ingest_end = Clock::now();
  sequencer.sort_channels();
  const auto sort_end = Clock::now();

  otx::SnapshotWriter writer(options.output_path);
  if (!writer.good()) {
    std::cerr << "failed to open output: " << options.output_path << '\n';
    return 1;
  }

  otx::BookBuilder builder;
  builder.set_snapshot_callback(writer.make_callback());

  while (sequencer.next(packet)) builder.handle_packet(packet);
  if (!writer.finish()) {
    std::cerr << "failed to write output\n";
    return 1;
  }
  const auto replay_end = Clock::now();

  std::cerr << "processed " << packet_count << " pcap records, decoded " << decoded_count
            << " market-data packets, wrote " << writer.row_count() << " rows\n";
  if (options.stats) {
    using Seconds = std::chrono::duration<double>;
    std::cerr << std::fixed << std::setprecision(3)
              << "stats read_decode_dedup_s=" << Seconds(ingest_end - start).count()
              << " sort_s=" << Seconds(sort_end - ingest_end).count()
              << " replay_write_s=" << Seconds(replay_end - sort_end).count()
              << " peak_unique_packets=" << sequencer.unique_count() << '\n';
  }
  return 0;
}
