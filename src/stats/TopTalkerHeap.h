#pragma once
// FR-2.1 / FR-2.2: traffic per IP (hash map) and top N talkers (max-heap).
#include <cstdint>
#include <iostream>
#include <queue>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

struct Talker {
    std::string ip;
    std::uint64_t bytes;
    std::uint64_t packets;
};

class TopTalkerHeap {
private:
    std::unordered_map<std::string, std::pair<std::uint64_t, std::uint64_t>> ipTrafficMap;  // bytes, packets

    void add(const std::string& ip, std::uint64_t bytes) {
        auto& entry = ipTrafficMap[ip];
        entry.first += bytes;
        ++entry.second;
    }

public:
    void addTraffic(const std::string& src, const std::string& dst, std::uint64_t bytes) {
        add(src, bytes);
        if (dst != src) add(dst, bytes);
    }

    // Heap is built in O(N), then the n largest are popped.
    std::vector<Talker> top(std::size_t n = 10) const {
        std::vector<std::pair<std::uint64_t, std::string>> items;
        items.reserve(ipTrafficMap.size());
        for (const auto& e : ipTrafficMap) items.emplace_back(e.second.first, e.first);
        std::priority_queue<std::pair<std::uint64_t, std::string>> heap(items.begin(), items.end());

        std::vector<Talker> result;
        while (!heap.empty() && result.size() < n) {
            const std::string ip = heap.top().second;
            result.push_back({ip, heap.top().first, ipTrafficMap.at(ip).second});
            heap.pop();
        }
        return result;
    }

    void displayStats() const {
        std::cout << "\n--- Top Talkers (bytes sent + received) ---" << std::endl;
        for (const auto& t : top())
            std::cout << t.ip << " | Bytes: " << t.bytes << " | Packets: " << t.packets << std::endl;
    }
};
