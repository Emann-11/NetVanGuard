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
#include "CaptureFile.h"
#include "PacketDecoder.h"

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
    bool verifyChecksums = true;

    void runRule(netvanguard::DetectionRule& rule, const netvanguard::Packet& packet) {
        if (auto alert = rule.evaluate(packet)) {
            std::cout << "[ALERT][" << alert->severity << "] " << alert->message << std::endl;
            logger.log(*alert);
            alerts.push_back(*alert);
        }
    }

public:
    void skipChecksumCheck() { verifyChecksums = false; }

    PcapReader(const std::string& path, const netvanguard::Config& config)
        : filePath(path),
          blocklistPath(config.blocklistPath),
          synFlood(config.synFloodPps, config.rateWindowSeconds),
          pingFlood(config.pingFloodPps, config.rateWindowSeconds),
          portScan(config.portScanThreshold, config.portScanWindowSeconds) {}

    const std::vector<netvanguard::Alert>& getAlerts() const { return alerts; }
    const netvanguard::ProtocolCounts& getProtocolCounts() const { return counts; }

    bool readPackets(TopTalkerHeap& tracker) {
        CaptureFile capture;
        if (!capture.open(filePath)) {
            std::cout << "[Error] Cannot read file (need an Ethernet .pcap or .pcapng): " << filePath << std::endl;
            return false;
        }

        if (blocklist.load(blocklistPath))
            std::cout << "[Info] Blocklist entries: " << blocklist.size() << std::endl;
        else
            std::cout << "[Warning] Blocklist not found: " << blocklistPath << ", blocklist check is off" << std::endl;

        if (!logger.open("alerts.json", "alerts.csv"))
            std::cout << "[Warning] Could not open alert log files" << std::endl;

        int packetCount = 0, badChecksum = 0;
        int tcpCount = 0, udpCount = 0, icmpCount = 0, otherCount = 0;
        Frame frame;
        Decoded decoded;

        while (capture.next(frame)) {
            if (!decodeFrame(frame.data, frame.timestamp, decoded)) continue;  // not IPv4 / IPv6
            const netvanguard::Packet& packet = decoded.packet;

            switch (packet.protocol) {
                case netvanguard::Protocol::TCP: tcpCount++; break;
                case netvanguard::Protocol::UDP: udpCount++; break;
                case netvanguard::Protocol::ICMP: icmpCount++; break;
                default: otherCount++;
            }

            // Business rule: only packets with a valid IP checksum reach the security rules.
            if (decoded.checksumOk || !verifyChecksums) {
                runRule(blocklist, packet);
                runRule(portScan, packet);
                runRule(synFlood, packet);
                runRule(pingFlood, packet);
            } else {
                badChecksum++;
            }

            // Traffic ko TopTalkerHeap mein add karein
            tracker.addTraffic(packet.srcIp, packet.destIp, frame.data.size());
            packetCount++;
        }

        if (!capture.warning().empty()) std::cout << "[Warning] " << capture.warning() << std::endl;
        if (capture.skipped())
            std::cout << "[Warning] Skipped " << capture.skipped() << " pcapng packets (not Ethernet or no timestamp)" << std::endl;
        if (badChecksum)
            std::cout << "[Warning] " << badChecksum << " packets had a bad IP checksum and were not checked by the rules"
                      << " (use --skip-checksum for captures taken with checksum offload)" << std::endl;

        std::cout << "[Info] Total Processed Packets: " << packetCount << std::endl;
        std::cout << "[Info] TCP: " << tcpCount << " | UDP: " << udpCount
                  << " | ICMP: " << icmpCount << " | Other: " << otherCount << std::endl;
        std::cout << "[Info] Total alerts: " << alerts.size() << std::endl;
        counts = {tcpCount, udpCount, icmpCount, otherCount};
        return true;
    }
};