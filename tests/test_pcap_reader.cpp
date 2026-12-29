// A corrupt or truncated capture must not crash the reader; port scan must ignore replies.
#include <cassert>
#include <cstdio>
#include <fstream>

#include "../src/parser/PcapReader.h"

static void readBroken(std::uint32_t length) {
    {
        std::ofstream f("broken_test.pcap", std::ios::binary);
        const PcapGlobalHeader g{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
        const PcapPacketHeader p{1, 0, length, length};
        f.write(reinterpret_cast<const char*>(&g), sizeof g);
        f.write(reinterpret_cast<const char*>(&p), sizeof p);
    }
    netvanguard::Config config;
    PcapReader reader("broken_test.pcap", config);
    TopTalkerHeap tracker;
    assert(reader.readPackets(tracker));
    assert(reader.getProtocolCounts().total() == 0);
    std::remove("broken_test.pcap");
}

int main() {
    using namespace netvanguard;
    readBroken(0xFFFFFFF0u);  // absurd length
    readBroken(100);          // data missing

    PortScanRule rule;
    for (int i = 0; i < 60; ++i) {
        Packet query;
        query.protocol = Protocol::UDP;
        query.srcIp = "192.168.0.2";
        query.destIp = "8.8.8.8";
        query.srcPort = static_cast<std::uint16_t>(40000 + i);
        query.destPort = 53;
        query.timestamp = 1.0 + i * 0.001;
        Packet reply = query;
        std::swap(reply.srcIp, reply.destIp);
        std::swap(reply.srcPort, reply.destPort);
        assert(!rule.evaluate(query));
        assert(!rule.evaluate(reply));
    }
    return 0;
}
