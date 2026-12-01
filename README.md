# badger - XDP DDoS Detection and Mitigation

A simple DDoS detection and mitigation system written in C with eBPF/XDP and `libbpf`. The idea is to drop common volumetric floods early in the XDP path before they reach the rest of the Linux network stack, while keeping a small userspace daemon watching sampled traffic to install mitigation rules automatically when packet rates spike.

## How it works

There are three parts to the project:

- **`src/xdp_filter.c`** (`xdp_filter.o`): The XDP program attached to an interface. It parses IPv4, UDP, and TCP headers, tracks per-CPU `seen`, `passed`, and `dropped` counters, and optionally pushes packet samples to a BPF ring buffer. Each IPv4 packet goes through four checks in order:
  1. Source IP/CIDR blocklist (`src_block`, LPM trie)
  2. Per-source token bucket rate limiter (`src_buckets`, LRU hash)
  3. UDP source and destination port blocklists (`drop_sports`, `drop_dports`)
  4. Global destination packet-per-second cap (`dst_budget`, 1-second window)

- **`src/detector.c`** (`detector`): Reads per-second packet rates from the `stats` map and consumes sampled packets from the ring buffer (only looking at packets that passed the filter). If passed traffic stays above a configured pps threshold for 3 consecutive seconds and there are at least 100 samples in that tick, it checks for a dominant pattern and updates the BPF maps:
  - UDP reflection: a UDP source port making up >= 20% of samples that matches a known amplifier port (53, 123, 389, 1900, 11211, 19, 161) gets added to `drop_sports`.
  - UDP flood: a UDP destination port making up >= 20% of samples gets added to `drop_dports`.
  - TCP ACK flood: tracks sources sending TCP ACK packets; if the top source is >= 30% of samples, its `/32` is added to `src_block`.
  - Fallback: if none of the above match (for example, a SYN flood or traffic with no clear signature) and `dst-budget` is unset, it sets `dst-budget` to 2000 pps.

- **`src/ctl.c`** (`ctl`): A small CLI for checking counters, adding or removing rules, and changing runtime config values in the BPF maps.

## Building

You need `clang`, `gcc`, `libbpf` development headers, and Linux kernel headers.

```bash
make
```

This builds `xdp_filter.o`, `ctl`, and `detector`.

## Running

The easiest way to try it locally is with the namespace lab scripts in `scripts/`. `lab_up.sh` sets up three network namespaces (`attacker` at `10.0.0.1`, `legit` at `10.0.0.2`, and `victim` at `10.0.0.3`) connected through a bridge (`br0`).

```bash
# bring up the test namespaces, compile, and attach the XDP program on victim
sudo bash scripts/lab_up.sh
sudo bash scripts/compile_and_reload.sh

# enable packet sampling (1 in 10 IPv4 packets) so the detector has data
sudo ./ctl set sample-rate 10

# start the detector (default threshold is 10000 pps)
sudo ./detector 1000
```

After making changes to `src/xdp_filter.c` (or shared headers), re-run `sudo bash scripts/compile_and_reload.sh` to rebuild and reload the XDP program on `victim`.

From there you can generate traffic from `attacker` or `legit` towards `10.0.0.3` using `ip netns exec attacker ...`. When you are done, tear down the namespaces with:

```bash
sudo bash scripts/lab_down.sh
```

There is also `scripts/setup_eno1.sh` (uses `xdp-loader` in skb mode) and a minimal `nginx.conf` (listening on `10.0.0.2:80`) for testing on a real interface between two machines.

## `ctl` usage

All `ctl` commands need root since they look up loaded BPF maps by name.

```bash
# print total seen, passed, and dropped packet counts
sudo ./ctl stats

# add or remove block rules (ports apply to UDP)
sudo ./ctl add dport 9999
sudo ./ctl del dport 9999
sudo ./ctl add sport 53
sudo ./ctl add src 10.0.0.1/32

# update runtime config (0 disables a setting)
sudo ./ctl set sample-rate 10     # sample ~1 in N IPv4 packets
sudo ./ctl set dst-budget 2000    # global pps cap
sudo ./ctl set src-rate 100       # per-source token refill rate (pps)
sudo ./ctl set src-burst 200      # per-source burst size (packets)

# show active rules and current config
sudo ./ctl list

# clear all blocked ports and source IPs (leaves config values intact)
sudo ./ctl reset
```

## Notes and limitations

- Only IPv4 traffic is filtered; non-IPv4 packets are passed straight through.
- All config values start at `0` (disabled). If `sample-rate` is left at `0`, the detector will see breaches from the `stats` map but won't have enough samples to pick a rule.
- Rules installed by `detector` stay active until you clear them manually (`ctl del` or `ctl reset`, and `ctl set dst-budget 0` if the fallback budget was triggered).
- The per-source token bucket in `xdp_filter.c` currently updates bucket state without atomics, so counts can be slightly racy under multi-CPU contention.
- Both `ctl` and `detector` locate maps by scanning all BPF maps by name, so only one instance of `xdp_filter.o` should be loaded at a time.
