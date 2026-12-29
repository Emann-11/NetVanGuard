#pragma once
#include <string>
#include <iostream>
#include <fstream>
#include <cstdint>
#include "../stats/TopTalkerHeap.h"
#include "../report/ReportGenerator.h"
#include <vector>
#include "../detector/blocklist_rule.h"
#include "../detector/port_scan_rule.h"
#include "../detector/syn_flood_rule.h"
#include "../detector/ping_flood_rule.h"
#include "../config/Config.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

struct PcapGlobalHeader {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

struct EthernetHeader {
    uint8_t dest_mac[6];
    uint8_t src_mac[6];
    uint16_t ether_type;
};

struct IPHeader {
    uint8_t ver_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dest_ip;
};

// ---- #23: TCP / UDP headers ----
struct TCPHeader {
    uint16_t src_port;
    uint16_t dest_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset;   // upper 4 bits = header length in 32-bit words
    uint8_t  flags;         // FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08 ACK=0x10 URG=0x20
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
};

struct UDPHeader {
    uint16_t src_port;
    uint16_t dest_port;
    uint16_t length;
    uint16_t checksum;
};

// TCP flag bit masks
const uint8_t TCP_FIN = 0x01;
const uint8_t TCP_SYN = 0x02;
const uint8_t TCP_RST = 0x04;
const uint8_t TCP_PSH = 0x08;
const uint8_t TCP_ACK = 0x10;
const uint8_t TCP_URG = 0x20;

// IP protocol numbers
const uint8_t PROTO_ICMP = 1;
const uint8_t PROTO_TCP  = 6;
const uint8_t PROTO_UDP  = 17;

class PcapReader {
private:
    std::string filePath;
    std::string blocklistPath;
    netvanguard::SynFloodRule synFlood;
    netvanguard::PingFloodRule pingFlood;
    netvanguard::PortScanRule portScan;
    netvanguard::BlocklistRule blocklist;
    netvanguard::AlertLogger logger;
    std::vector<netvanguard::Alert> alerts;
    netvanguard::ProtocolCounts counts;

    void runRule(netvanguard::DetectionRule& rule, const netvanguard::Packet& packet) {
        if (auto alert = rule.evaluate(packet)) {
            std::cout << "[ALERT][" << alert->severity << "] " << alert->message << std::endl;
            logger.log(*alert);
            alerts.push_back(*alert);
        }
    }

    // Temporary: prints the first few TCP/UDP packets so ports/flags can be checked
    // against Wireshark. Set to false (or remove) once parsing is verified.
    static const bool DEBUG_PORTS = false;
    static const int  DEBUG_LIMIT = 12;

public:
    PcapReader(const std::string& path, const netvanguard::Config& config)
        : filePath(path),
          blocklistPath(config.blocklistPath),
          synFlood(config.synFloodPps, config.rateWindowSeconds),
          pingFlood(config.pingFloodPps, config.rateWindowSeconds),
          portScan(config.portScanThreshold, config.portScanWindowSeconds) {}

    const std::vector<netvanguard::Alert>& getAlerts() const { return alerts; }
    const netvanguard::ProtocolCounts& getProtocolCounts() const { return counts; }

    bool readPackets(TopTalkerHeap& tracker) {
        std::ifstream file(filePath, std::ios::binary);
        if (!file.is_open()) {
            std::cout << "[Error] PCAP file open nahi ho saki: " << filePath << std::endl;
            return false;
        }

        PcapGlobalHeader g_header;
        file.read(reinterpret_cast<char*>(&g_header), sizeof(g_header));
        // Only little-endian classic pcap (microseconds) with Ethernet frames is supported.
        if (!file || g_header.magic_number != 0xa1b2c3d4 || g_header.network != 1) {
            std::cout << "[Error] Unsupported file (need a classic Ethernet .pcap): " << filePath << std::endl;
            return false;
        }
        std::cout << "[Success] PCAP Global Header read! Magic Number: " << std::hex << g_header.magic_number << std::dec << std::endl;

        if (blocklist.load(blocklistPath))
            std::cout << "[Info] Blocklist entries: " << blocklist.size() << std::endl;
        else
            std::cout << "[Warning] Blocklist not found: " << blocklistPath << ", blocklist check is off" << std::endl;

        if (!logger.open("alerts.json", "alerts.csv"))
            std::cout << "[Warning] Could not open alert log files" << std::endl;

        PcapPacketHeader p_header;
        int packetCount = 0;
        int tcpCount = 0, udpCount = 0, icmpCount = 0, otherCount = 0;
        int debugShown = 0;

        while (file.read(reinterpret_cast<char*>(&p_header), sizeof(p_header))) {
            // A corrupt length must not drive the allocation (256 KiB is libpcap's largest snaplen).
            if (p_header.incl_len > 262144) {
                std::cout << "[Warning] Corrupt packet length " << p_header.incl_len
                          << ", stopped reading the capture" << std::endl;
                break;
            }

            std::string packetData(p_header.incl_len, '\0');
            if (!file.read(&packetData[0], p_header.incl_len)) {
                std::cout << "[Warning] Truncated last packet, skipped" << std::endl;
                break;
            }

            // Need at least Ethernet + minimum IP header
            if (p_header.incl_len < sizeof(EthernetHeader) + sizeof(IPHeader)) {
                continue;
            }

            // Only IPv4 (0x0800). This skips ARP and other non-IP frames.
            const EthernetHeader* eth = reinterpret_cast<const EthernetHeader*>(packetData.data());
            if (ntohs(eth->ether_type) != 0x0800) {
                continue;
            }

            const IPHeader* ip_header = reinterpret_cast<const IPHeader*>(packetData.data() + sizeof(EthernetHeader));

            // IP header length is variable: IHL (lower 4 bits) * 4 bytes
            size_t ipLen = (ip_header->ver_ihl & 0x0F) * 4;
            if (ipLen < sizeof(IPHeader) || p_header.incl_len < sizeof(EthernetHeader) + ipLen) {
                continue;
            }

            in_addr src_addr;
            src_addr.s_addr = ip_header->src_ip;
            std::string srcIpStr = inet_ntoa(src_addr);

            in_addr dst_addr;
            dst_addr.s_addr = ip_header->dest_ip;
            std::string dstIpStr = inet_ntoa(dst_addr);

            // Transport layer starts right after the IP header
            const char* transport = packetData.data() + sizeof(EthernetHeader) + ipLen;
            size_t remaining = p_header.incl_len - sizeof(EthernetHeader) - ipLen;

            uint16_t srcPort = 0, dstPort = 0;
            uint8_t tcpFlags = 0;
            const char* protoName = "OTHER";

            if (ip_header->protocol == PROTO_TCP && remaining >= sizeof(TCPHeader)) {
                const TCPHeader* tcp = reinterpret_cast<const TCPHeader*>(transport);
                srcPort  = ntohs(tcp->src_port);
                dstPort  = ntohs(tcp->dest_port);
                tcpFlags = tcp->flags;
                protoName = "TCP";
                tcpCount++;
            } else if (ip_header->protocol == PROTO_UDP && remaining >= sizeof(UDPHeader)) {
                const UDPHeader* udp = reinterpret_cast<const UDPHeader*>(transport);
                srcPort = ntohs(udp->src_port);
                dstPort = ntohs(udp->dest_port);
                protoName = "UDP";
                udpCount++;
            } else if (ip_header->protocol == PROTO_ICMP) {
                protoName = "ICMP";
                icmpCount++;
            } else {
                otherCount++;
            }

            if (DEBUG_PORTS && debugShown < DEBUG_LIMIT && (ip_header->protocol == PROTO_TCP || ip_header->protocol == PROTO_UDP)) {
                std::cout << "[Debug] " << protoName << " " << srcIpStr << ":" << srcPort
                          << " -> " << dstIpStr << ":" << dstPort;
                if (ip_header->protocol == PROTO_TCP) {
                    std::cout << " flags=0x" << std::hex << static_cast<int>(tcpFlags) << std::dec;
                    if (tcpFlags & TCP_SYN) std::cout << " SYN";
                    if (tcpFlags & TCP_ACK) std::cout << " ACK";
                    if (tcpFlags & TCP_RST) std::cout << " RST";
                    if (tcpFlags & TCP_FIN) std::cout << " FIN";
                }
                std::cout << std::endl;
                debugShown++;
            }

            // Detection rules ke liye Packet struct fill karo
            netvanguard::Packet packet;
            packet.srcIp = srcIpStr;
            packet.destIp = dstIpStr;
            packet.srcPort = srcPort;
            packet.destPort = dstPort;
            packet.tcpFlags = tcpFlags;
            packet.timestamp = p_header.ts_sec + p_header.ts_usec / 1e6;
            packet.payloadLen = static_cast<uint32_t>(remaining);

            const std::string name = protoName;
            if (name == "TCP") {
                packet.protocol = netvanguard::Protocol::TCP;
                size_t tcpLen = (static_cast<uint8_t>(transport[12]) >> 4) * 4;
                packet.payloadLen = remaining >= tcpLen ? static_cast<uint32_t>(remaining - tcpLen) : 0;
            } else if (name == "UDP") {
                packet.protocol = netvanguard::Protocol::UDP;
                packet.payloadLen = static_cast<uint32_t>(remaining - sizeof(UDPHeader));
            } else if (name == "ICMP" && remaining >= 8) {
                packet.protocol = netvanguard::Protocol::ICMP;
                packet.icmpType = static_cast<uint8_t>(transport[0]);
                packet.icmpCode = static_cast<uint8_t>(transport[1]);
                packet.payloadLen = static_cast<uint32_t>(remaining - 8);
            }

            runRule(blocklist, packet);
            runRule(portScan, packet);
            runRule(synFlood, packet);
            runRule(pingFlood, packet);

            // Traffic ko TopTalkerHeap mein add karein
            tracker.addTraffic(srcIpStr, dstIpStr, p_header.incl_len);

            packetCount++;
        }

        std::cout << "[Info] Total Processed Packets: " << packetCount << std::endl;
        std::cout << "[Info] TCP: " << tcpCount << " | UDP: " << udpCount
                  << " | ICMP: " << icmpCount << " | Other: " << otherCount << std::endl;
        std::cout << "[Info] Total alerts: " << alerts.size() << std::endl;
        counts = {tcpCount, udpCount, icmpCount, otherCount};
        return true;
    }
};