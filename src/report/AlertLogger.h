#pragma once
// FR-4.1: writes each alert to alerts.json and alerts.csv and flushes immediately.
// Alerts are appended, so earlier runs are kept. Single-threaded use only.
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iterator>
#include <string>

#include "../detector/detection_types.h"

namespace netvanguard {

// UTC time with milliseconds, from the packet header timestamp.
inline std::string formatTime(double ts) {
    const long long ms = static_cast<long long>(ts * 1000.0 + 0.5);
    const std::time_t sec = static_cast<std::time_t>(ms / 1000);
    char date[32] = "";
    if (const std::tm* t = std::gmtime(&sec)) std::strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S", t);
    char out[48];
    std::snprintf(out, sizeof out, "%s.%03dZ", date, static_cast<int>(ms % 1000));
    return out;
}

inline std::string jsonEscape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); out += b; }
        else out += static_cast<char>(c);
    }
    return out;
}

// Quoted field; a leading =,+,-,@ is prefixed so spreadsheets do not run it as a formula.
inline std::string csvField(const std::string& s) {
    std::string out = "\"";
    if (!s.empty() && std::string("=+-@").find(s[0]) != std::string::npos) out += '\'';
    for (char c : s) {
        if (c == '"') out += '"';
        out += (c == '\r' || c == '\n') ? ' ' : c;
    }
    return out + "\"";
}

class AlertLogger {
public:
    bool open(const std::string& jsonPath, const std::string& csvPath) {
        // Keep an existing JSON log if it ends the way we write it; otherwise move it aside.
        std::string old;
        {
            std::ifstream in(jsonPath, std::ios::binary);
            old.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        const bool usable = old.size() >= 4 && old[0] == '[' && old.compare(old.size() - 3, 3, "\n]\n") == 0;
        if (!old.empty() && !usable) std::rename(jsonPath.c_str(), (jsonPath + ".bak").c_str());
        if (!usable) std::ofstream(jsonPath, std::ios::binary | std::ios::trunc) << "[\n]\n";
        first_ = !usable || old == "[\n]\n";
        json_.open(jsonPath, std::ios::binary | std::ios::in | std::ios::out);

        const bool newCsv = std::ifstream(csvPath, std::ios::binary).peek() == std::ifstream::traits_type::eof();
        csv_.open(csvPath, std::ios::binary | std::ios::app);
        if (newCsv) csv_ << "timestamp,rule_id,src_ip,dest_ip,severity,message\n" << std::flush;
        return json_.good() && csv_.good();
    }

    void log(const Alert& a) {
        if (csv_.is_open()) {
            csv_ << csvField(formatTime(a.timestamp)) << ',' << csvField(a.ruleId) << ','
                 << csvField(a.srcIp) << ',' << csvField(a.destIp) << ','
                 << csvField(a.severity) << ',' << csvField(a.message) << '\n' << std::flush;
        }
        if (json_.is_open()) {
            json_.seekp(-2, std::ios::end);  // overwrite the closing "]\n" so the file stays valid
            if (!first_) { json_.seekp(-1, std::ios::cur); json_ << ",\n"; }
            json_ << "  {\"timestamp\":\"" << formatTime(a.timestamp)
                  << "\",\"rule_id\":\"" << jsonEscape(a.ruleId)
                  << "\",\"src_ip\":\"" << jsonEscape(a.srcIp)
                  << "\",\"dest_ip\":\"" << jsonEscape(a.destIp)
                  << "\",\"severity\":\"" << jsonEscape(a.severity)
                  << "\",\"message\":\"" << jsonEscape(a.message) << "\"}\n]\n" << std::flush;
            first_ = false;
        }
    }

private:
    std::ofstream json_, csv_;
    bool first_ = true;
};

}  // namespace netvanguard
