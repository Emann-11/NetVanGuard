#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>

#include "../src/parser/CaptureFile.h"
#include "../src/parser/PacketDecoder.h"
#include "../src/report/AlertLogger.h"
#include "../src/detector/ipv6_blocklist_trie.h"
#include "../src/detector/sliding_window_queue.h"

static std::string bytes(std::initializer_list<int> v) {
    std::string s;
    for (int b : v) s += static_cast<char>(b);
    return s;
}
static std::string le32(std::uint32_t v) {
    return bytes({int(v & 255), int(v >> 8 & 255), int(v >> 16 & 255), int(v >> 24 & 255)});
}
static std::string block(std::uint32_t type, const std::string& body) {
    const std::uint32_t total = static_cast<std::uint32_t>(body.size() + 12);
    return le32(type) + le32(total) + body + le32(total);
}

int main() {
    const std::string mac(12, '\0');
    // IPv4 UDP with a correct header checksum (0x66cc).
    std::string v4 = mac + bytes({8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x66, 0xcc, 10, 0, 0, 1, 10, 0, 0, 5,
                                  0x04, 0xd2, 0, 53, 0, 8, 0, 0});
    Decoded d;
    assert(decodeFrame(v4, 1.0, d) && d.checksumOk && d.packet.destPort == 53 && d.packet.srcIp == "10.0.0.1");
    v4[24] ^= 1;
    assert(decodeFrame(v4, 1.0, d) && !d.checksumOk);

    // IPv6 ICMP echo request behind a hop-by-hop header.
    std::string v6 = mac + bytes({0x86, 0xdd, 0x60, 0, 0, 0, 0, 16, 0, 64});
    v6 += bytes({0xfe, 0x80}) + std::string(13, '\0') + bytes({1});
    v6 += bytes({0x20, 0x01, 0x0d, 0xb8}) + std::string(11, '\0') + bytes({2});
    v6 += bytes({58, 0, 0, 0, 0, 0, 0, 0}) + bytes({128, 0, 0, 0, 0, 1, 0, 1});
    assert(decodeFrame(v6, 1.0, d) && d.packet.srcIp == "fe80::1" && d.packet.destIp == "2001:db8::2");
    assert(d.packet.protocol == netvanguard::Protocol::ICMP && d.packet.icmpType == 8);
    for (std::size_t n = 0; n < v6.size(); ++n) decodeFrame(v6.substr(0, n), 1.0, d);  // truncation is safe

    // pcapng: section header, Ethernet interface, one enhanced packet at t = 2.5 s.
    std::string ng = block(0x0A0D0D0A, le32(0x1A2B3C4D) + le32(1) + le32(0xFFFFFFFF) + le32(0xFFFFFFFF));
    ng += block(1, le32(1) + le32(0));
    ng += block(6, le32(0) + le32(0) + le32(2500000) + le32(v6.size()) + le32(v6.size()) + v6 +
                       std::string((4 - v6.size() % 4) % 4, '\0'));
    std::ofstream("t.pcapng", std::ios::binary) << ng;
    {
        CaptureFile c;
        Frame f;
        assert(c.open("t.pcapng") && c.next(f) && f.data == v6 && f.timestamp > 2.49 && f.timestamp < 2.51);
        assert(!c.next(f) && c.warning().empty());
    }
    std::remove("t.pcapng");

    IPv6BlocklistTrie t;
    assert(t.insert("2001:db8::/32") && t.insert("fe80::1") && t.size() == 2);
    assert(t.contains("2001:db8:ffff::9") && t.contains("fe80:0:0:0:0:0:0:1"));
    assert(!t.contains("2001:db9::1") && !t.contains("fe80::2") && !t.contains("10.0.0.1"));
    for (const char* bad : {"", ":::", "1::2::3", "12345::", "::/129", "::/", "1:2:3", "g::"}) assert(!t.insert(bad));

    netvanguard::SlidingWindowQueue q(1.0);
    for (double when : {5.0, 4.5, 4.8, 3.0}) q.push(when);  // 3.0 is already outside the window
    assert(q.count() == 3 && q.oldest() == 4.5 && q.latest() == 5.0);

    // Logs append across runs.
    std::remove("t_log.json");
    std::remove("t_log.csv");
    for (int run = 0; run < 2; ++run) {
        netvanguard::AlertLogger log;
        assert(log.open("t_log.json", "t_log.csv"));
        log.log({1.0, "X", "a", "b", "HIGH", "m"});
    }
    std::ifstream in("t_log.csv");
    std::string line;
    int lines = 0;
    while (std::getline(in, line)) ++lines;
    assert(lines == 3);
    std::remove("t_log.json");
    std::remove("t_log.csv");
    std::cout << "Parser and log tests passed\n";
}
