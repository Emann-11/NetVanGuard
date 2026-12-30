#pragma once
// FR-1.2: Ethernet -> IPv4 / IPv6 -> TCP / UDP / ICMP, with bounds checks on every header.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>

#include "../detector/detection_types.h"

struct Decoded {
    netvanguard::Packet packet;
    bool checksumOk = true;  // IPv4 header checksum; IPv6 has none
};

namespace decoder {

inline unsigned byteAt(const std::string& d, std::size_t i) { return static_cast<unsigned char>(d[i]); }
inline unsigned be16(const std::string& d, std::size_t i) { return byteAt(d, i) << 8 | byteAt(d, i + 1); }

inline std::string ipv4Text(const std::string& d, std::size_t at) {
    char out[16];
    std::snprintf(out, sizeof out, "%u.%u.%u.%u", byteAt(d, at), byteAt(d, at + 1), byteAt(d, at + 2), byteAt(d, at + 3));
    return out;
}

// RFC 5952 form: the longest run of two or more zero groups becomes "::".
inline std::string ipv6Text(const std::string& d, std::size_t at) {
    unsigned g[8];
    for (int i = 0; i < 8; ++i) g[i] = be16(d, at + 2 * i);
    int best = -1, bestLen = 1;
    for (int i = 0; i < 8;) {
        int j = i;
        while (j < 8 && g[j] == 0) ++j;
        if (j - i > bestLen) { best = i; bestLen = j - i; }
        i = j == i ? i + 1 : j;
    }
    std::string out;
    for (int i = 0; i < 8; ++i) {
        if (i == best) { out += "::"; i += bestLen - 1; continue; }
        if (!out.empty() && out.back() != ':') out += ':';
        char part[8];
        std::snprintf(part, sizeof part, "%x", g[i]);
        out += part;
    }
    return out;
}

inline bool ipv4ChecksumOk(const std::string& d, std::size_t at, std::size_t len) {
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < len; i += 2) sum += be16(d, at + i);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return sum == 0xFFFF;
}

inline void transport(const std::string& d, std::size_t at, std::size_t end, unsigned proto, bool v6,
                      netvanguard::Packet& p) {
    using netvanguard::Protocol;
    const std::size_t n = end - at;
    p.payloadLen = static_cast<std::uint32_t>(n);
    if (proto == 6 && n >= 20) {
        p.protocol = Protocol::TCP;
        p.srcPort = static_cast<std::uint16_t>(be16(d, at));
        p.destPort = static_cast<std::uint16_t>(be16(d, at + 2));
        p.tcpFlags = static_cast<std::uint8_t>(byteAt(d, at + 13));
        const std::size_t header = (byteAt(d, at + 12) >> 4) * 4;
        p.payloadLen = n >= header ? static_cast<std::uint32_t>(n - header) : 0;
    } else if (proto == 17 && n >= 8) {
        p.protocol = Protocol::UDP;
        p.srcPort = static_cast<std::uint16_t>(be16(d, at));
        p.destPort = static_cast<std::uint16_t>(be16(d, at + 2));
        p.payloadLen = static_cast<std::uint32_t>(n - 8);
    } else if (proto == (v6 ? 58u : 1u) && n >= 8) {
        p.protocol = Protocol::ICMP;
        unsigned type = byteAt(d, at);
        // ICMPv6 echo request/reply (128/129) are mapped to the types the ping rule knows.
        if (v6) type = type == 128 ? netvanguard::ICMP_ECHO_REQUEST
                     : type == 129 ? netvanguard::ICMP_ECHO_REPLY : 255;
        p.icmpType = static_cast<std::uint8_t>(type);
        p.icmpCode = static_cast<std::uint8_t>(byteAt(d, at + 1));
        p.payloadLen = static_cast<std::uint32_t>(n - 8);
    }
}

}  // namespace decoder

// False if the frame is not a usable IPv4 or IPv6 packet.
inline bool decodeFrame(const std::string& d, double timestamp, Decoded& out) {
    using namespace decoder;
    out = Decoded{};
    out.packet.timestamp = timestamp;
    if (d.size() < 14) return false;
    const unsigned type = be16(d, 12);

    if (type == 0x0800) {
        if (d.size() < 34) return false;
        const std::size_t header = (byteAt(d, 14) & 0x0F) * 4;
        if (byteAt(d, 14) >> 4 != 4 || header < 20 || d.size() < 14 + header) return false;
        const std::size_t total = be16(d, 16);  // 0 with segmentation offload
        const std::size_t end = total >= header ? std::min(d.size(), 14 + total) : d.size();
        out.checksumOk = ipv4ChecksumOk(d, 14, header);
        out.packet.srcIp = ipv4Text(d, 26);
        out.packet.destIp = ipv4Text(d, 30);
        const bool laterFragment = (be16(d, 20) & 0x1FFF) != 0;
        transport(d, 14 + header, end, laterFragment ? 255 : byteAt(d, 23), false, out.packet);
        return true;
    }

    if (type == 0x86DD) {
        if (d.size() < 54 || byteAt(d, 14) >> 4 != 6) return false;
        const std::size_t length = be16(d, 18);
        const std::size_t end = length ? std::min(d.size(), 54 + length) : d.size();
        out.packet.srcIp = ipv6Text(d, 22);
        out.packet.destIp = ipv6Text(d, 38);
        unsigned next = byteAt(d, 20);
        std::size_t at = 54;
        // Walk extension headers: hop-by-hop, routing, destination, fragment, authentication.
        while ((next == 0 || next == 43 || next == 60 || next == 44 || next == 51) && at + 8 <= end) {
            const std::size_t size = next == 44 ? 8 : next == 51 ? (byteAt(d, at + 1) + 2) * 4 : (byteAt(d, at + 1) + 1) * 8;
            const bool laterFragment = next == 44 && (be16(d, at + 2) & 0xFFF8) != 0;
            next = laterFragment ? 255 : byteAt(d, at);
            at += size;
        }
        transport(d, std::min(at, end), end, next, true, out.packet);
        return true;
    }
    return false;
}
