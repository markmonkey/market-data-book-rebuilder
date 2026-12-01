#!/usr/bin/env python3
"""Black-box acceptance suite for the compiled `build-book` replay CLI.

Every case feeds the real binary one small synthetic little-endian PCAP built
byte-by-byte in this file, then checks the exit status, the output CSV, or
both.  The whole suite runs well under a second and touches nothing outside
its scratch directories.

Coverage groups:

  ContainerBoundaryTests  PCAP file and record framing: empty-but-valid file,
                          truncated global header, empty file, big-endian and
                          nanosecond magics, non-Ethernet link types, snaplen
                          0, incl_len vs orig_len/snaplen, truncated record
                          header and truncated payload.
  NetworkPacketTests      Ethernet/VLAN/IPv4/UDP envelope: 802.1Q single tag,
                          QinQ double tag, IPv4 options (IHL=24), Ethernet
                          trailer padding, IP fragmentation, non-UDP and
                          non-IPv4, truncated UDP lengths, malformed copies
                          followed by a valid copy of the same key.
  SequencingTests         (channel_id, sequence) dedup and merge order: heavy
                          cross-channel interleave, late first packets with big
                          gaps plus duplicates, per-channel clock rollback,
                          equal timestamps broken by channel id, sequence gaps,
                          sparse sequences near 2**32.
  BookAndTradeTests       Order book and trade accounting: same-price
                          aggregation with partial/full fills and cancels,
                          12-level depth with 11th-level promotion, order-id
                          reuse after cancel and after full fill, cross-symbol
                          order-id isolation, duplicate and unknown ids, IOC
                          and zero-quantity filters, trades without resting
                          orders, oversized trades, both sides resting,
                          self-trade with one shared id, price extremes with
                          128-bit turnover, UTC time extremes, CSV symbol
                          escaping, invalid symbols.
  CliGuardTests           --input/--output aliasing (same file or a symlink),
                          missing output directory, missing or unknown
                          arguments, missing input file.

Usage: python3 tests/test_replay.py path/to/bin/build-book  (as `make test` does)
"""
import csv
import io
import struct
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

BINARY = Path(sys.argv.pop(1)).resolve()


def pcap_global(snaplen=65535, linktype=1, magic=0xa1b2c3d4, byte_order='<'):
    """A classic little-endian PCAP global header with the given quirks."""
    return struct.pack(byte_order + 'IHHIIII', magic, 2, 4, 0, 0, snaplen, linktype)


GLOBAL = pcap_global()

COLUMNS = (['time', 'ts_ns', 'symbol']
           + [f'{side}{level}_{field}' for side in ('ask', 'bid') for level in range(1, 11)
              for field in ('price', 'qty', 'orders')]
           + ['cum_volume', 'cum_turnover', 'high_price', 'low_price', 'last_price'])
HEADER = ','.join(COLUMNS) + '\n'


def expected_utc_time(ts_ns):
    """The CSV `time` column for an event timestamp, per the output spec."""
    seconds, nanos = divmod(ts_ns, 10 ** 9)
    moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return moment.strftime('%Y%m%d %H:%M:%S') + '.%03d' % (nanos // 10 ** 6)


def msg(kind, seq, ts, body, channel=1, symbol=b'X'):
    """One market-data message: 25-byte common header plus a type body."""
    return struct.pack('<HBHIQ8s', 25 + len(body), kind, channel, seq, ts, symbol) + body


def add(seq, ts, oid, qty=10, price=42, side=1, order_type=1, **kw):
    """NewOrder.  order_type: 1 = limit, 2 = IOC."""
    return msg(1, seq, ts, struct.pack('<QqIBB', oid, price, qty, side, order_type), **kw)


def cancel(seq, ts, oid, **kw):
    """CancelOrder: remove the full remaining quantity of one resting order."""
    return msg(2, seq, ts, struct.pack('<Q', oid), **kw)


def trade(seq, ts, bid, ask, price, qty, **kw):
    """Trade: `bid`/`ask` are the buy-side and sell-side order ids."""
    return msg(4, seq, ts, struct.pack('<QQqIQ', bid, ask, price, qty, seq), **kw)


def frame(payload, fragment=0, eth=0x0800, vlans=(), options=b'', protocol=17,
          udp_length=None, ip_length=None, trailer=0):
    """One Ethernet II frame: MACs, ethertype, VLAN tags, IPv4, UDP, payload, padding.

    vlans lists TPIDs outermost first (0x8100 single tag, 0x88a8 outer QinQ);
    options extend the IPv4 header beyond 20 bytes; trailer pads past the
    IPv4 total length, as real Ethernet minimum-frame padding does.
    """
    udp_len = (8 + len(payload)) if udp_length is None else udp_length
    udp = struct.pack('!HHHH', 10, 20, udp_len, 0) + payload
    ihl = 20 + len(options)
    total = ihl + len(udp)
    ip = (struct.pack('!BBHHHBBHII', 0x40 | ihl // 4, 0,
                      total if ip_length is None else ip_length,
                      0, fragment, 64, protocol, 0, 0, 0)
          + options + udp)
    link = struct.pack('!H', eth) + ip
    for tpid in reversed(vlans):  # the outermost tag ends up right after the MACs
        link = struct.pack('!HH', tpid, 0x0064) + link
    return bytes(12) + link + bytes(trailer)


def record(payload, fragment=0, eth=0x0800, vlans=(), options=b'', protocol=17,
           udp_length=None, ip_length=None, trailer=0, orig_len=None):
    """One PCAP record wrapping a frame; orig_len defaults to the frame length."""
    data = frame(payload, fragment=fragment, eth=eth, vlans=vlans, options=options,
                 protocol=protocol, udp_length=udp_length, ip_length=ip_length,
                 trailer=trailer)
    return struct.pack('<IIII', 0, 0, len(data),
                       len(data) if orig_len is None else orig_len) + data


class ReplayTest(unittest.TestCase):
    """Shared harness: run the CLI on synthetic bytes inside a scratch directory."""

    maxDiff = None

    def execute(self, data, global_header=GLOBAL):
        scratch = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(scratch.cleanup)
        source, dest = Path(scratch.name, 'in.pcap'), Path(scratch.name, 'out.csv')
        source.write_bytes(global_header + data)
        proc = subprocess.run([BINARY, '--input', str(source), '--output', str(dest)],
                              capture_output=True)
        return proc, dest

    def run_capture(self, data, success=True, global_header=GLOBAL):
        """Success: return parsed CSV rows.  Failure: nonzero exit, no output CSV."""
        proc, dest = self.execute(data, global_header)
        if success:
            self.assertEqual(proc.returncode, 0, proc.stderr.decode('utf-8', 'replace'))
            with dest.open(newline='') as f:
                return list(csv.DictReader(f))
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(dest.exists(), 'a rejected capture must not create the output CSV')
        return None

    def capture_text(self, data, global_header=GLOBAL):
        proc, dest = self.execute(data, global_header)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode('utf-8', 'replace'))
        return dest.read_text()

    def replay(self, *messages):
        return self.run_capture(b''.join(record(m) for m in messages))


class ContainerBoundaryTests(ReplayTest):
    """PCAP container framing: every malformed input must exit nonzero and
    leave no output CSV behind; the one valid-but-empty input must produce
    exactly the header row."""

    def test_empty_valid_pcap_writes_header_only(self):
        text = self.capture_text(b'')
        self.assertEqual(text, HEADER)

    def test_truncated_global_header(self):
        for partial in (GLOBAL[:16], GLOBAL[:23]):
            self.run_capture(record(add(1, 1, 1)), success=False, global_header=partial)

    def test_empty_file(self):
        self.run_capture(b'', success=False, global_header=b'')

    def test_foreign_magic_numbers(self):
        big_endian = struct.pack('>IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        nanosecond = struct.pack('<IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 65535, 1)
        for header in (big_endian, nanosecond):
            self.run_capture(record(add(1, 1, 1)), success=False, global_header=header)

    def test_non_ethernet_link_type(self):
        for linktype in (113, 0):  # Linux cooked capture, raw/unknown
            header = pcap_global(linktype=linktype)
            self.run_capture(record(add(1, 1, 1)), success=False, global_header=header)

    def test_zero_snaplen(self):
        self.run_capture(record(add(1, 1, 1)), success=False,
                         global_header=pcap_global(snaplen=0))

    def test_incl_len_exceeds_orig_len(self):
        self.run_capture(record(add(1, 1, 1), orig_len=88), success=False)

    def test_incl_len_exceeds_snaplen(self):
        self.run_capture(record(add(1, 1, 1)), success=False,
                         global_header=pcap_global(snaplen=60))

    def test_truncated_record_header(self):
        # Only 8 of the 16 record-header bytes are present.
        self.run_capture(record(add(1, 1, 1))[:16 + 8], success=False)
        # A single stray byte after a complete record is a truncated header too.
        self.run_capture(record(add(1, 1, 1)) + b'\x00', success=False)

    def test_truncated_record_payload(self):
        # The header promises 89 captured bytes but only 40 follow.
        self.run_capture(record(add(1, 1, 1))[:16 + 40], success=False)

    def test_truncated_record(self):
        # Original suite intent: truncated payload, and stray bytes after the global header.
        self.run_capture(record(add(1, 1, 1))[:-1], success=False)
        self.run_capture(bytes(3), success=False)


class NetworkPacketTests(ReplayTest):
    """Ethernet/VLAN/IPv4/UDP envelope handling.  Rejected envelopes must
    silently drop the packet; a later valid copy of the same key must recover."""

    def test_single_vlan_8021q(self):
        rows = self.run_capture(record(add(1, 10, 1), vlans=(0x8100,)))
        self.assertEqual([(r['bid1_price'], r['bid1_qty'], r['bid1_orders']) for r in rows],
                         [('42', '10', '1')])

    def test_qinq_double_vlan(self):
        rows = self.run_capture(record(add(1, 10, 1), vlans=(0x88a8, 0x8100)))
        self.assertEqual([(r['bid1_price'], r['bid1_qty'], r['bid1_orders']) for r in rows],
                         [('42', '10', '1')])

    def test_ipv4_options(self):
        # Four option bytes (NOP NOP NOP EOL) push the IPv4 header to 24 bytes.
        rows = self.run_capture(record(add(1, 10, 1), options=b'\x01\x01\x01\x00'))
        self.assertEqual([(r['bid1_price'], r['bid1_qty'], r['bid1_orders']) for r in rows],
                         [('42', '10', '1')])

    def test_ethernet_trailer_padding(self):
        # Six zero bytes trail the IPv4 total length, as minimum-frame padding does.
        rows = self.run_capture(record(add(1, 10, 1), trailer=6))
        self.assertEqual([(r['bid1_price'], r['bid1_qty'], r['bid1_orders']) for r in rows],
                         [('42', '10', '1')])

    def test_ip_fragments_rejected(self):
        # DF alone marks a complete packet and must replay; MF flag and any
        # fragment offset must be rejected.
        data = b''.join([
            record(add(1, 10, 1), fragment=0x4000),
            record(add(2, 20, 2), fragment=0x2000),
            record(add(3, 30, 3), fragment=0x0001),
        ])
        rows = self.run_capture(data)
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows], [('10', '10')])

    def test_non_udp_and_non_ipv4_rejected(self):
        data = b''.join([
            record(add(1, 10, 1), protocol=6),   # TCP
            record(add(2, 20, 2), eth=0x86dd),   # IPv6
            record(add(3, 30, 3), eth=0x0806),   # ARP
            record(add(4, 40, 4)),               # well-formed message still replays
        ])
        rows = self.run_capture(data)
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows], [('40', '10')])

    def test_udp_length_mismatch_rejected(self):
        data = b''.join([
            record(add(1, 10, 1), udp_length=12),   # shorter than the message
            record(add(2, 20, 2), udp_length=200),  # longer than the IPv4 payload
            record(add(3, 30, 3)),
        ])
        rows = self.run_capture(data)
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows], [('30', '10')])

    def test_bad_frames_then_valid_copy(self):
        # Original suite intent: a stack of malformed copies of one key, then
        # one valid copy of that key — exactly one snapshot from the valid one.
        a = add(1, 1, 1, symbol=b'A,"B')
        bad = add(1, 1, 1, symbol=b'WRONG')
        frames = [record(bad, fragment=8192), record(bad, eth=0x86dd),
                  record(bad, ip_length=74),  # IPv4 total length one byte short
                  record(bad + b'x'), record(bad[:-1]),
                  record(bad[:-2] + bytes([0, 1])),  # invalid side byte
                  record(bad[:-1] + bytes([2]))]     # IOC order type
        rows = self.run_capture(b''.join(frames) + record(a))
        self.assertEqual([r['symbol'] for r in rows], ['A,"B'])


class SequencingTests(ReplayTest):
    """Dedup by (channel_id, sequence), per-channel sequence order, and the
    cross-channel merge ordered by (event_ts_ns, channel_id)."""

    def test_interleaving(self):
        # Original suite intent: cross-channel order, duplicates, and the
        # first valid copy of a key winning.
        a = add(1, 10, 1)
        rows = self.replay(add(4, 20, 3), add(2, 20, 2), a, a, add(2, 20, 9, qty=99),
                           add(1, 15, 1, channel=2, symbol=b'Y'))
        self.assertEqual([(r['symbol'], r['bid1_qty']) for r in rows],
                         [('X', '10'), ('Y', '10'), ('X', '20'), ('X', '30')])

    def test_cross_channel_heavy_interleave(self):
        # Channel 7 carries even event times, channel 8 odd ones; the capture
        # order is heavily shuffled but the output must interleave the two
        # channels in strict event-time order.
        x = [add(s, 100 + 2 * (s - 1), 10 * s, channel=7) for s in range(1, 7)]
        y = [add(s, 101 + 2 * (s - 1), 20 * s, channel=8, symbol=b'Y') for s in range(1, 7)]
        capture = [y[5], x[0], y[2], x[5], y[0], x[3], y[4], x[1], y[1], x[4], y[3], x[2]]
        rows = self.run_capture(b''.join(record(m) for m in capture))
        expected = [(str(ts), 'X' if ts % 2 == 0 else 'Y') for ts in range(100, 112)]
        self.assertEqual([(r['ts_ns'], r['symbol']) for r in rows], expected)

    def test_late_first_packet_and_duplicate(self):
        # Sequence 1 first arrives 19 sequences late; a duplicate of sequence
        # 20 with different content must be dropped in favour of the first copy.
        data = b''.join([
            record(add(20, 200, 20)),
            record(add(1, 100, 1)),
            record(add(20, 201, 99, qty=77)),
            record(add(21, 210, 21)),
        ])
        rows = self.run_capture(data)
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows],
                         [('100', '10'), ('200', '20'), ('210', '30')])

    def test_intra_channel_clock_rollback_keeps_sequence_order(self):
        rows = self.replay(add(1, 300, 1), add(2, 100, 2), add(3, 200, 3))
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows],
                         [('300', '10'), ('100', '20'), ('200', '30')])

    def test_equal_timestamps_break_tie_by_channel_id(self):
        data = b''.join([
            record(add(1, 500, 1, channel=3, symbol=b'W')),
            record(add(1, 500, 1, channel=1, symbol=b'X')),
            record(add(1, 500, 1, channel=2, symbol=b'Y')),
        ])
        rows = self.run_capture(data)
        self.assertEqual([r['symbol'] for r in rows], ['X', 'Y', 'W'])

    def test_sequence_gaps_do_not_halt_replay(self):
        rows = self.replay(add(1, 1, 1), add(2, 2, 2), add(7, 7, 7), add(9, 9, 9),
                           add(3, 3, 3))  # late arrival inside the gap
        self.assertEqual([r['ts_ns'] for r in rows], ['1', '2', '3', '7', '9'])

    def test_sparse_sequences_near_uint32_limit(self):
        base = 10 ** 9
        data = b''.join([
            record(add(base, 1, 1)),
            record(add(base + 5, 2, 5)),
            record(add(base, 3, 9, qty=77)),  # duplicate at a sparse key — dropped
            record(add(base + 7, 4, 7)),
            record(add(4294967295, 5, 8)),
        ])
        rows = self.run_capture(data)
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows],
                         [('1', '10'), ('2', '20'), ('4', '30'), ('5', '40')])


class BookAndTradeTests(ReplayTest):
    """Order book state transitions, trade accounting, and CSV rendering."""

    def test_aggregation(self):
        # Original suite intent: same-price aggregation, partial fills, full
        # exhaustion, cancels, and cumulative volume/turnover.
        rows = self.replay(add(1, 1, 10), add(2, 2, 20), trade(3, 3, 10, 90, 42, 4),
                           cancel(4, 4, 20), trade(5, 5, 10, 91, 42, 8),
                           cancel(6, 6, 20))
        self.assertEqual([(r['bid1_qty'], r['bid1_orders']) for r in rows],
                         [('10', '1'), ('20', '2'), ('16', '2'), ('6', '1'), ('', '')])
        self.assertEqual((rows[-1]['cum_volume'], rows[-1]['cum_turnover']), ('12', '504'))

    def test_signed_prices_and_wide_turnover(self):
        # Original suite intent: zero price, INT64_MIN price, and a turnover
        # product that only fits in 128 bits.
        rows = self.replay(trade(1, 1, 1, 2, 0, 1), trade(2, 2, 1, 2, -(2 ** 63), 3))
        self.assertEqual(rows[0]['last_price'], '0')
        self.assertEqual((rows[-1]['high_price'], rows[-1]['low_price'], rows[-1]['cum_turnover']),
                         ('0', str(-(2 ** 63)), str(-3 * 2 ** 63)))

    def test_depth(self):
        # Original suite intent: 12 resting levels, best level cancelled,
        # the 11th level promoting into the visible top ten.
        rows = self.replay(*(add(i, i, i, price=i, side=2) for i in range(1, 13)),
                           cancel(13, 13, 1))
        self.assertEqual((rows[-1]['ask1_price'], rows[-1]['ask10_price']), ('2', '11'))

    def test_same_price_level_lifecycle(self):
        rows = self.replay(
            add(1, 1, 10),
            add(2, 2, 20, qty=20),           # second order joins the same level
            trade(3, 3, 10, 999, 42, 4),     # partial fill of order 10
            trade(4, 4, 10, 999, 42, 6),     # order 10 exhausted, order 20 remains
            trade(5, 5, 20, 999, 42, 20),    # order 20 exhausted, level empty
            cancel(6, 6, 20),                # unknown cancel — no snapshot
        )
        self.assertEqual([(r['bid1_qty'], r['bid1_orders']) for r in rows],
                         [('10', '1'), ('30', '2'), ('26', '2'), ('20', '1'), ('', '')])
        last = rows[-1]
        self.assertEqual((last['cum_volume'], last['cum_turnover'], last['high_price'],
                          last['low_price'], last['last_price']),
                         ('30', '1260', '42', '42', '42'))

    def test_eleventh_level_promotes_into_top_ten(self):
        rows = self.replay(*(add(i, i, i, price=i, side=2) for i in range(1, 13)),
                           cancel(13, 13, 1))
        self.assertEqual([rows[-2][f'ask{n}_price'] for n in range(1, 11)],
                         [str(n) for n in range(1, 11)])
        self.assertEqual([rows[-1][f'ask{n}_price'] for n in range(1, 11)],
                         [str(n) for n in range(2, 12)])
        self.assertEqual([rows[-1][f'bid{n}_price'] for n in range(1, 11)], [''] * 10)

    def test_order_id_reuse_after_cancel_and_full_fill(self):
        rows = self.replay(
            add(1, 1, 7, qty=10, price=42),
            cancel(2, 2, 7),
            add(3, 3, 7, qty=5, price=41),    # reuse after cancel
            trade(4, 4, 7, 999, 41, 5),       # fully filled
            add(5, 5, 7, qty=3, price=40),    # reuse after full fill
        )
        self.assertEqual([(r['bid1_price'], r['bid1_qty']) for r in rows],
                         [('42', '10'), ('', ''), ('41', '5'), ('', ''), ('40', '3')])

    def test_same_order_id_across_symbols_isolated(self):
        rows = self.replay(
            add(1, 1, 7, qty=10, price=42, symbol=b'X'),
            add(2, 2, 7, qty=30, price=43, symbol=b'Y'),
            cancel(3, 3, 7, symbol=b'X'),
            cancel(4, 4, 7, symbol=b'Y'),
        )
        self.assertEqual([r['symbol'] for r in rows], ['X', 'Y', 'X', 'Y'])
        self.assertEqual([(r['bid1_price'], r['bid1_qty']) for r in rows],
                         [('42', '10'), ('43', '30'), ('', ''), ('', '')])

    def test_duplicate_active_order_id_ignored(self):
        rows = self.replay(
            add(1, 1, 7, qty=10, price=42),
            add(2, 2, 7, qty=5, price=99),   # duplicate active id — ignored, no snapshot
            add(3, 3, 8, qty=7, price=50),
            cancel(4, 4, 7),                  # removes the ORIGINAL 10 @ 42
        )
        self.assertEqual([(r['bid1_price'], r['bid1_qty'], r['bid2_price'], r['bid2_qty'])
                         for r in rows],
                         [('42', '10', '', ''), ('50', '7', '42', '10'), ('50', '7', '', '')])

    def test_unknown_cancel_ignored_and_replay_continues(self):
        rows = self.replay(add(1, 1, 1), cancel(2, 2, 999), add(3, 3, 2))
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows],
                         [('1', '10'), ('3', '20')])

    def test_ioc_and_zero_quantity_filtered(self):
        rows = self.replay(
            add(1, 1, 1, order_type=2),   # IOC — filtered
            add(2, 2, 2, qty=0),          # zero quantity — filtered
            trade(3, 3, 1, 2, 42, 0),     # zero-quantity trade — filtered
            add(4, 4, 4),
        )
        self.assertEqual([(r['ts_ns'], r['bid1_qty']) for r in rows], [('4', '10')])

    def test_trade_without_resting_orders(self):
        rows = self.replay(trade(1, 5, 11, 22, 42, 5))
        row = rows[0]
        self.assertEqual((row['bid1_price'], row['ask1_price']), ('', ''))
        self.assertEqual((row['cum_volume'], row['cum_turnover'], row['high_price'],
                          row['low_price'], row['last_price']),
                         ('5', '210', '42', '42', '42'))

    def test_oversized_trade_counts_declared_quantity(self):
        rows = self.replay(add(1, 1, 7, qty=5), trade(2, 2, 7, 999, 42, 100))
        row = rows[-1]
        self.assertEqual((row['bid1_price'], row['cum_volume'], row['cum_turnover']),
                         ('', '100', '4200'))

    def test_trade_reduces_both_resting_sides(self):
        rows = self.replay(
            add(1, 1, 5, qty=10, price=40),
            add(2, 2, 6, qty=8, price=45, side=2),
            trade(3, 3, 5, 6, 45, 8),
        )
        row = rows[-1]
        self.assertEqual((row['bid1_price'], row['bid1_qty'], row['bid1_orders']),
                         ('40', '2', '1'))
        self.assertEqual((row['ask1_price'], row['ask1_qty'], row['ask1_orders']),
                         ('', '', ''))
        self.assertEqual((row['cum_volume'], row['cum_turnover']), ('8', '360'))

    def test_self_trade_same_id_reduces_matching_side_once(self):
        rows = self.replay(
            add(1, 1, 9, qty=10, price=50, side=2),
            trade(2, 2, 9, 9, 50, 4),  # both sides name the same resting sell
        )
        row = rows[-1]
        self.assertEqual((row['ask1_price'], row['ask1_qty'], row['ask1_orders']),
                         ('50', '6', '1'))
        self.assertEqual(row['bid1_price'], '')
        self.assertEqual(row['cum_volume'], '4')

    def test_extreme_prices_and_128bit_turnover(self):
        big, small = 2 ** 63 - 1, -(2 ** 63)
        rows = self.replay(trade(1, 1, 1, 2, 0, 1), trade(2, 2, 1, 2, big, 5),
                           trade(3, 3, 1, 2, small, 3))
        self.assertEqual([r['cum_turnover'] for r in rows],
                         ['0', str(5 * big), str(5 * big + 3 * small)])
        self.assertEqual([r['high_price'] for r in rows], ['0', str(big), str(big)])
        self.assertEqual([r['low_price'] for r in rows], ['0', '0', str(small)])
        self.assertEqual([r['last_price'] for r in rows], ['0', str(big), str(small)])

    def test_utc_time_at_ns_extremes(self):
        rows = self.replay(add(1, 0, 1), add(2, 2 ** 64 - 1, 2))
        self.assertEqual([r['time'] for r in rows],
                         ['19700101 00:00:00.000', expected_utc_time(2 ** 64 - 1)])
        self.assertEqual([r['ts_ns'] for r in rows], ['0', str(2 ** 64 - 1)])

    def test_symbol_csv_escaping(self):
        text = self.capture_text(b''.join([
            record(add(1, 1, 1, symbol=b'A,"B')),   # comma and quote
            record(add(2, 2, 2, symbol=b'AB C')),    # interior space
        ]))
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual([r['symbol'] for r in rows], ['A,"B', 'AB C'])
        self.assertIn('"A,""B"', text)  # quoted, with the inner quote doubled
        self.assertIn(',AB C,', text)   # no quoting needed without comma/quote

    def test_invalid_symbols_rejected(self):
        rows = self.replay(
            add(1, 1, 1, symbol=b'A\x01B'),    # control character — rejected
            add(2, 2, 2, symbol=b'        '),  # all spaces — rejected after trim
            add(3, 3, 3),                      # well-formed message still replays
        )
        self.assertEqual([(r['ts_ns'], r['symbol']) for r in rows], [('3', 'X')])


class CliGuardTests(ReplayTest):
    """Argument and filesystem misuse must never clobber the input."""

    def test_input_output_same_file_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            source = Path(tmp, 'in.pcap')
            payload = GLOBAL + record(add(1, 1, 1))
            source.write_bytes(payload)
            proc = subprocess.run([BINARY, '--input', str(source), '--output', str(source)],
                                  capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(source.read_bytes(), payload)

    def test_output_symlink_to_input_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            source, link = Path(tmp, 'in.pcap'), Path(tmp, 'out.pcap')
            payload = GLOBAL + record(add(1, 1, 1))
            source.write_bytes(payload)
            link.symlink_to(source)
            proc = subprocess.run([BINARY, '--input', str(source), '--output', str(link)],
                                  capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(source.read_bytes(), payload)
            self.assertTrue(link.is_symlink())

    def test_missing_output_directory_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            source, dest = Path(tmp, 'in.pcap'), Path(tmp, 'no', 'such', 'dir', 'out.csv')
            source.write_bytes(GLOBAL)
            proc = subprocess.run([BINARY, '--input', str(source), '--output', str(dest)],
                                  capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(dest.exists())

    def test_missing_or_unknown_arguments_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            source, dest = Path(tmp, 'in.pcap'), Path(tmp, 'out.csv')
            source.write_bytes(GLOBAL)
            argvs = [[],
                     ['--input', str(source)],
                     ['--output', str(dest)],
                     ['--input'],
                     ['--input', str(source), '--output', str(dest), '--verbose']]
            for argv in argvs:
                with self.subTest(argv=argv):
                    proc = subprocess.run([BINARY, *argv], capture_output=True)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertFalse(dest.exists())

    def test_missing_input_file_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            absent, dest = Path(tmp, 'absent.pcap'), Path(tmp, 'out.csv')
            proc = subprocess.run([BINARY, '--input', str(absent), '--output', str(dest)],
                                  capture_output=True)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(dest.exists())


if __name__ == '__main__':
    unittest.main()
