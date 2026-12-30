#pragma once
// FR-3.3: Blocklist IP Lookup.
// Checks source and destination IP of every packet against the trie.
// Raises one alert per blocked IP, not one per packet.

#include <fstream>
#include <string>
#include <unordered_set>

#include "detection_types.h"
#include "ip_blocklist_trie.h"
#include "ipv6_blocklist_trie.h"

namespace netvanguard {

class BlocklistRule : public DetectionRule {
public:
    // One IP or CIDR range per line; '#' starts a comment. Returns false if the file cannot be opened.
    bool load(const std::string& path) {
        std::ifstream file(path);
        if (!file) return false;
        std::string line;
        while (std::getline(file, line)) {
            line = line.substr(0, line.find('#'));
            const auto first = line.find_first_not_of(" \t\r");
            if (first == std::string::npos) continue;
            line = line.substr(first, line.find_last_not_of(" \t\r") - first + 1);
            if (line.find(':') != std::string::npos) trie6_.insert(line);
            else trie_.insert(line);
        }
        return true;
    }

    std::size_t size() const { return trie_.size() + trie6_.size(); }

    std::optional<Alert> evaluate(const Packet& p) override {
        for (const std::string* ip : {&p.srcIp, &p.destIp}) {
            if (!(ip->find(':') != std::string::npos ? trie6_.contains(*ip) : trie_.contains(*ip)) || !alerted_.insert(*ip).second) continue;
            // If both ends are new blocked IPs, the second one alerts on its next packet.
            return Alert{p.timestamp, "BLOCKLIST", p.srcIp, p.destIp, "HIGH",
                         "Traffic with blocklisted IP " + *ip + " (" + p.srcIp + " -> " + p.destIp + ")"};
        }
        return std::nullopt;
    }

private:
    IPBlocklistTrie trie_;
    IPv6BlocklistTrie trie6_;
    std::unordered_set<std::string> alerted_;
};

}  // namespace netvanguard
