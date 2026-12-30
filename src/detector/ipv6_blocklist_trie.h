#pragma once
// FR-3.3 for IPv6: binary prefix trie, at most 128 steps per lookup.
#include <array>
#include <cstddef>
#include <string>
#include <vector>

class IPv6BlocklistTrie {
public:
    // "addr" or "addr/len". Returns false for invalid text or a duplicate entry.
    bool insert(const std::string& entry) {
        const auto slash = entry.find('/');
        int length = 128;
        if (slash != std::string::npos) {
            const std::string n = entry.substr(slash + 1);
            if (n.empty() || n.size() > 3 || n.find_first_not_of("0123456789") != std::string::npos) return false;
            length = std::stoi(n);
            if (length > 128) return false;
        }
        Address a;
        if (!parse(entry.substr(0, slash), a)) return false;
        int node = 0;
        for (int i = 0; i < length; ++i) {
            const int bit = bitAt(a, i);
            if (!nodes_[node].child[bit]) {
                const int created = static_cast<int>(nodes_.size());
                nodes_.push_back({});
                nodes_[node].child[bit] = created;
            }
            node = nodes_[node].child[bit];
        }
        if (nodes_[node].blocked) return false;
        nodes_[node].blocked = true;
        ++size_;
        return true;
    }

    bool contains(const std::string& address) const {
        Address a;
        if (!parse(address, a)) return false;
        int node = 0;
        for (int i = 0; i <= 128; ++i) {
            if (nodes_[node].blocked) return true;
            if (i == 128 || !(node = nodes_[node].child[bitAt(a, i)])) break;
        }
        return false;
    }

    std::size_t size() const { return size_; }

private:
    using Address = std::array<unsigned, 8>;
    struct Node {
        int child[2] = {0, 0};  // 0 = none (the root is never a child)
        bool blocked = false;
    };

    static int bitAt(const Address& a, int i) { return (a[i / 16] >> (15 - i % 16)) & 1; }

    // Hex groups with at most one "::".
    static bool parse(const std::string& s, Address& out) {
        const auto gap = s.find("::");
        if (gap != std::string::npos && s.find("::", gap + 1) != std::string::npos) return false;
        auto groups = [](const std::string& part, std::vector<unsigned>& g) {
            if (part.empty()) return true;
            std::size_t start = 0;
            while (true) {
                const auto end = part.find(':', start);
                const std::string h = part.substr(start, end == std::string::npos ? end : end - start);
                if (h.empty() || h.size() > 4 || h.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos)
                    return false;
                g.push_back(static_cast<unsigned>(std::stoul(h, nullptr, 16)));
                if (end == std::string::npos) return true;
                start = end + 1;
            }
        };
        std::vector<unsigned> head, tail;
        if (!groups(s.substr(0, gap), head)) return false;
        if (gap != std::string::npos && !groups(s.substr(gap + 2), tail)) return false;
        const std::size_t n = head.size() + tail.size();
        if (gap == std::string::npos ? n != 8 : n > 7) return false;
        out.fill(0);
        for (std::size_t i = 0; i < head.size(); ++i) out[i] = head[i];
        for (std::size_t i = 0; i < tail.size(); ++i) out[8 - tail.size() + i] = tail[i];
        return true;
    }

    std::vector<Node> nodes_{Node{}};
    std::size_t size_ = 0;
};
