#pragma once
// FR-1.1: reads Ethernet frames from classic pcap (either byte order, micro or nano) and pcapng.
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

struct Frame {
    double timestamp = 0;
    std::string data;
};

class CaptureFile {
public:
    bool open(const std::string& path) {
        file_.open(path, std::ios::binary);
        std::string magic;
        if (!read(magic, 4)) return false;
        const std::uint32_t m = u32(magic, 0);  // read as little-endian
        if (m == 0x0A0D0D0A) {
            ng_ = true;
            file_.seekg(0);
            return true;
        }
        if (m == 0xa1b2c3d4 || m == 0xa1b23c4d) big_ = false;
        else if (m == 0xd4c3b2a1 || m == 0x4d3cb2a1) big_ = true;
        else return false;
        nanos_ = m == 0xa1b23c4d || m == 0x4d3cb2a1;
        std::string rest;
        return read(rest, 20) && (u32(rest, 16) & 0xFFFF) == 1;  // Ethernet only
    }

    // False at end of file, or on damage (then warning() says why).
    bool next(Frame& f) { return ng_ ? nextNg(f) : nextClassic(f); }
    const std::string& warning() const { return warning_; }
    // pcapng packets that could not be used: non-Ethernet interface or no timestamp.
    std::size_t skipped() const { return skipped_; }

private:
    static constexpr std::uint32_t MAX_FRAME = 262144;        // libpcap's largest snaplen
    static constexpr std::uint32_t MAX_BLOCK = 16 * 1048576;  // cap for any pcapng block

    struct Interface {
        bool ethernet;
        double unit;  // seconds per timestamp tick
    };

    bool read(std::string& out, std::size_t n) {
        out.assign(n, '\0');
        return n == 0 || static_cast<bool>(file_.read(&out[0], static_cast<std::streamsize>(n)));
    }
    std::uint32_t u32(const std::string& s, std::size_t at) const {
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i)
            v |= static_cast<std::uint32_t>(static_cast<unsigned char>(s[at + i])) << (big_ ? 24 - 8 * i : 8 * i);
        return v;
    }
    std::uint16_t u16(const std::string& s, std::size_t at) const {
        const unsigned a = static_cast<unsigned char>(s[at]), b = static_cast<unsigned char>(s[at + 1]);
        return static_cast<std::uint16_t>(big_ ? (a << 8 | b) : (b << 8 | a));
    }
    bool fail(const char* why) {
        warning_ = why;
        return false;
    }

    bool nextClassic(Frame& f) {
        std::string h;
        if (!read(h, 16)) return false;
        const std::uint32_t len = u32(h, 8);
        if (len > MAX_FRAME) return fail("Corrupt packet length, stopped reading the capture");
        if (!read(f.data, len)) return fail("Truncated last packet, skipped");
        f.timestamp = u32(h, 0) + u32(h, 4) / (nanos_ ? 1e9 : 1e6);
        return true;
    }

    bool nextNg(Frame& f) {
        std::string head, body;
        while (read(head, 8)) {
            const bool section = head.compare(0, 4, "\x0A\x0D\x0D\x0A", 4) == 0;
            std::string order;
            if (section) {  // the byte-order magic decides how to read this section
                if (!read(order, 4)) return fail("Truncated pcapng section header");
                big_ = static_cast<unsigned char>(order[0]) == 0x1A;
                interfaces_.clear();
            }
            const std::uint32_t type = u32(head, 0), total = u32(head, 4);
            const std::uint32_t used = section ? 12 : 8;
            if (total < used + 4 || total % 4 != 0 || total > MAX_BLOCK)
                return fail("Corrupt pcapng block, stopped reading the capture");
            if (!read(body, total - used)) return fail("Truncated pcapng block, skipped");
            body.resize(body.size() - 4);  // drop the trailing length

            if (type == 1 && body.size() >= 8) {  // interface description
                Interface itf{u16(body, 0) == 1, 1e-6};
                for (std::size_t at = 8; at + 4 <= body.size();) {
                    const std::uint16_t code = u16(body, at), len = u16(body, at + 2);
                    if (code == 0 || at + 4 + len > body.size()) break;
                    if (code == 9 && len >= 1) {  // if_tsresol
                        const unsigned r = static_cast<unsigned char>(body[at + 4]);
                        itf.unit = 1.0;
                        for (unsigned i = 0; i < (r & 0x7F); ++i) itf.unit /= (r & 0x80) ? 2 : 10;
                    }
                    at += 4 + (len + 3u) / 4 * 4;
                }
                interfaces_.push_back(itf);
            } else if (type == 6 && body.size() >= 20) {  // enhanced packet
                const std::uint32_t id = u32(body, 0), len = u32(body, 12);
                if (len > MAX_FRAME || len > body.size() - 20) return fail("Corrupt pcapng packet length");
                if (id >= interfaces_.size() || !interfaces_[id].ethernet) {
                    ++skipped_;
                    continue;
                }
                const std::uint64_t ticks = static_cast<std::uint64_t>(u32(body, 4)) << 32 | u32(body, 8);
                f.timestamp = static_cast<double>(ticks) * interfaces_[id].unit;
                f.data = body.substr(20, len);
                return true;
            } else if (type == 3 || type == 2) {  // simple or obsolete packet block
                ++skipped_;
            }
        }
        return false;
    }

    std::ifstream file_;
    bool ng_ = false, big_ = false, nanos_ = false;
    std::vector<Interface> interfaces_;
    std::string warning_;
    std::size_t skipped_ = 0;
};
