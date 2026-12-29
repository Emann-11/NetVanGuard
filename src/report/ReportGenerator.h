#pragma once
// FR-4.2: self-contained HTML report (works offline). All inserted text is escaped.
#include <fstream>
#include <string>
#include <vector>

#include "AlertLogger.h"
#include "../stats/TopTalkerHeap.h"

namespace netvanguard {

struct ProtocolCounts {
    int tcp = 0, udp = 0, icmp = 0, other = 0;
    int total() const { return tcp + udp + icmp + other; }
};

inline std::string htmlEscape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c;
        }
    }
    return out;
}

inline bool writeReport(const std::string& path, const ProtocolCounts& p,
                        const std::vector<Talker>& talkers, const std::vector<Alert>& alerts) {
    std::ofstream f(path);
    if (!f) return false;

    const double total = p.total() ? p.total() : 1;
    const double a = 100 * p.tcp / total, b = a + 100 * p.udp / total, c = b + 100 * p.icmp / total;

    f << "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
         "<title>NetVanguard Report</title><style>"
         "body{font-family:sans-serif;max-width:900px;margin:2em auto;padding:0 1em}"
         "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px;text-align:left}"
         ".pie{width:180px;height:180px;border-radius:50%;-webkit-print-color-adjust:exact;print-color-adjust:exact}"
         ".k{display:inline-block;width:12px;height:12px;margin-right:6px}"
         "</style></head><body><h1>NetVanguard Security Report</h1>"
      << "<p>IPv4 packets: " << p.total() << " | Alerts: " << alerts.size() << "</p>";

    f << "<h2>Protocols</h2>";
    if (p.total()) {
        f << "<div class=\"pie\" style=\"background:conic-gradient(#2563eb 0 " << a
          << "%,#16a34a " << a << "% " << b << "%,#f59e0b " << b << "% " << c
          << "%,#9ca3af " << c << "% 100%)\"></div>";
    }
    const struct { const char* name; const char* color; int n; } rows[] = {
        {"TCP", "#2563eb", p.tcp}, {"UDP", "#16a34a", p.udp},
        {"ICMP", "#f59e0b", p.icmp}, {"Other", "#9ca3af", p.other}};
    for (const auto& r : rows)
        f << "<div><span class=\"k\" style=\"background:" << r.color << "\"></span>" << r.name << ": " << r.n << "</div>";

    f << "<h2>Top talkers</h2><table><tr><th>IP</th><th>Bytes</th><th>Packets</th></tr>";
    for (const auto& t : talkers)
        f << "<tr><td>" << htmlEscape(t.ip) << "</td><td>" << t.bytes << "</td><td>" << t.packets << "</td></tr>";

    f << "</table><h2>Threats</h2>";
    if (alerts.empty()) {
        f << "<p>No alerts raised.</p>";
    } else {
        f << "<table><tr><th>Time (UTC)</th><th>Rule</th><th>Source</th><th>Destination</th><th>Severity</th><th>Message</th></tr>";
        for (const auto& x : alerts) {
            f << "<tr>";
            for (const std::string& cell : {formatTime(x.timestamp), x.ruleId, x.srcIp, x.destIp, x.severity, x.message})
                f << "<td>" << htmlEscape(cell) << "</td>";
            f << "</tr>";
        }
        f << "</table>";
    }
    f << "</body></html>\n";
    return f.good();
}

}  // namespace netvanguard
