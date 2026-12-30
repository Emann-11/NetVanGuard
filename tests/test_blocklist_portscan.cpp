#include <cassert>
#include <iostream>
#include "blocklist_rule.h"
#include "port_scan_rule.h"
using namespace netvanguard;

static Packet pkt(const char* s, const char* d, int port, double t) {
    Packet p;
    p.srcIp = s; p.destIp = d; p.destPort = static_cast<std::uint16_t>(port);
    p.protocol = Protocol::TCP; p.tcpFlags = TCP_SYN; p.timestamp = t;
    return p;
}

static int scan(int ports, double gap) {
    PortScanRule rule;
    int alerts = 0;
    for (int i = 0; i < ports; ++i)
        if (rule.evaluate(pkt("10.0.0.1", "10.0.0.5", i + 1, i * gap))) ++alerts;
    return alerts;
}

int main(int, char**) {
    assert(scan(49, 0.01) == 0);
    assert(scan(50, 0.01) == 1);
    assert(scan(200, 0.01) == 1);
    assert(scan(200, 0.1) == 0);  // only about 31 ports in any 3 s window

    BlocklistRule block;
    assert(block.load("blocklist.txt") && block.size() == 3);
    assert(block.evaluate(pkt("203.0.113.9", "10.0.0.5", 80, 1)));
    assert(!block.evaluate(pkt("203.0.113.9", "10.0.0.5", 80, 2)));
    assert(block.evaluate(pkt("10.0.0.5", "198.51.100.7", 80, 3)));
    assert(!block.evaluate(pkt("10.0.0.1", "10.0.0.5", 80, 4)));
    std::cout << "Blocklist and port scan tests passed\n";
}
