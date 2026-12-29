#pragma once
// FR-5.1: detection thresholds and the blocklist path, read from a flat JSON file.
// If the file is missing or invalid, the default values are used.

#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <cctype>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <string>

namespace netvanguard {

struct Config {
    std::size_t portScanThreshold = 50;
    double portScanWindowSeconds = 3.0;
    double synFloodPps = 500.0;
    double pingFloodPps = 200.0;
    double rateWindowSeconds = 1.0;  // window for the SYN and ping flood rates
    std::string blocklistPath = "blocklist.txt";
};

namespace detail {

struct Value {
    std::string text;
    bool isString = false;
};

// Parses {"key": number or "string", ...}. Nested values are not supported.
inline bool parseFlatJson(const std::string& s, std::map<std::string, Value>& out) {
    std::size_t i = 0;
    auto skip = [&] { while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i; };
    auto eat = [&](char c) { skip(); if (i < s.size() && s[i] == c) { ++i; return true; } return false; };
    auto str = [&](std::string& v) {
        if (!eat('"')) return false;
        while (i < s.size() && s[i] != '"') {
            if (s[i] == '\\') {  // only \\ , \" and \/ are accepted
                if (++i >= s.size() || std::string("\\\"/").find(s[i]) == std::string::npos) return false;
            }
            v += s[i++];
        }
        return eat('"');
    };

    if (!eat('{')) return false;
    if (!eat('}')) {
        do {
            std::string key;
            Value v;
            if (!str(key) || !eat(':')) return false;
            skip();
            if (i < s.size() && s[i] == '"') {
                v.isString = true;
                if (!str(v.text)) return false;
            } else {
                while (i < s.size() && std::string("0123456789.+-eE").find(s[i]) != std::string::npos) v.text += s[i++];
                if (v.text.empty()) return false;
            }
            out[key] = v;
        } while (eat(','));
        if (!eat('}')) return false;
    }
    skip();
    return i == s.size();
}

inline bool positive(const Value& v, double& out) {
    if (v.isString) return false;
    char* end = nullptr;
    const double d = std::strtod(v.text.c_str(), &end);
    if (*end != '\0' || !std::isfinite(d) || d <= 0) return false;
    out = d;
    return true;
}

}  // namespace detail

// Returns false if the file cannot be opened or is invalid; config then keeps the defaults.
// A relative blocklist_path is resolved from the folder that holds the config file.
inline bool loadConfig(const std::string& path, Config& config) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return false;
    const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

    std::map<std::string, detail::Value> values;
    if (!detail::parseFlatJson(text, values)) return false;

    Config c;
    for (const auto& [key, v] : values) {
        double n = 0;
        if (key == "blocklist_path") {
            if (!v.isString || v.text.empty()) return false;
            const bool absolute = v.text[0] == '/' || v.text[0] == '\\' || (v.text.size() > 1 && v.text[1] == ':');
            const auto slash = path.find_last_of("/\\");
            c.blocklistPath = (absolute || slash == std::string::npos) ? v.text : path.substr(0, slash + 1) + v.text;
        } else if (key == "port_scan_threshold") {
            if (!detail::positive(v, n) || n != std::floor(n) || n > 65536) return false;
            c.portScanThreshold = static_cast<std::size_t>(n);
        } else if (key == "port_scan_window_seconds") {
            if (!detail::positive(v, c.portScanWindowSeconds)) return false;
        } else if (key == "syn_flood_pps") {
            if (!detail::positive(v, c.synFloodPps)) return false;
        } else if (key == "ping_flood_pps") {
            if (!detail::positive(v, c.pingFloodPps)) return false;
        } else if (key == "rate_window_seconds") {
            if (!detail::positive(v, c.rateWindowSeconds)) return false;
        } else {
            std::cout << "[Warning] Unknown config key: " << key << std::endl;
        }
    }
    config = c;
    return true;
}

}  // namespace netvanguard
