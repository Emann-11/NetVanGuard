# NetVanguard

A C++17 network intrusion detection tool that analyses `.pcap` captures.

It detects port scans, SYN floods, ping floods and traffic with blocklisted IPs, lists the top talkers, and writes `alerts.json`, `alerts.csv` and `report.html`.

## Build (CMake)

```
cmake -S . -B build
cmake --build build
```

On Windows with MinGW, add `-G "MinGW Makefiles"` to the first command.

Without CMake (from the project folder; add `-lws2_32` on Windows):

```
g++ -std=c++17 src/main.cpp src/detector/syn_flood_rule.cpp src/detector/ping_flood_rule.cpp -o netvanguard
```

## Run

Run from the project folder so that `config.json` is found. Output files are written to the current folder.

```
./build/netvanguard samples/syn_flood.pcap
./build/netvanguard samples/ping_flood.pcap --config config.json
```

With the Visual Studio generator the program is in `build\Debug\netvanguard.exe`.

Reads Ethernet `.pcap` and `.pcapng` files and analyses IPv4 and IPv6. The blocklist takes IPv4 and IPv6 addresses or CIDR ranges (IPv4-mapped forms such as `::ffff:1.2.3.4` are not accepted).

`alerts.json` and `alerts.csv` keep alerts from earlier runs; `report.html` shows the latest run.

Packets with a bad IPv4 header checksum are not checked by the detection rules. Captures taken on the sending machine can have empty checksums (offload); use `--skip-checksum` for those.

## GUI (optional)

Build the program first (see above), then run with Python 3.8+:

```
python gui/netvanguard_gui.py
```

## Configuration (`config.json`)

| Key | Default | Meaning |
|---|---|---|
| `port_scan_threshold` | 50 | Unique destination ports from one source that raise an alert |
| `port_scan_window_seconds` | 3 | Time window for the port scan rule |
| `syn_flood_pps` | 500 | Unanswered SYNs per second (alert above this) |
| `ping_flood_pps` | 200 | ICMP echo requests per second (alert above this) |
| `rate_window_seconds` | 1 | Window used to measure both flood rates |
| `blocklist_path` | `blocklist.txt` | One IP or CIDR range per line, relative to the config file |

If the file is missing or invalid, the defaults are used.

## Sample captures (`samples/`)

| File | Expected alerts |
|---|---|
| `syn_flood.pcap` (synthetic) | SYN flood |
| `ping_flood.pcap` (synthetic) | Ping flood |
| `nmap_standard_scan.pcap` | Port scan |
| `nmap_os_scan.pcap` | Port scan, SYN flood |
| `nmap_ack_port80.pcap` | None |

## Tests

```
ctest --test-dir build --output-on-failure
```

With the Visual Studio generator add `-C Debug`.
