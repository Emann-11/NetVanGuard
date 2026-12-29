#pragma once
// FR-3.1: Port Scan Detection.
// Alerts when one source IP touches `portLimit` (default 50) or more unique destination
// ports within `windowSeconds` (default 3). One alert per source until it drops below half.

#include <cstdio>
#include <string>
#include <unordered_map>

#include "detection_types.h"
#include "sliding_window_queue.h"

namespace netvanguard {

class PortScanRule : public DetectionRule {
public:
    explicit PortScanRule(std::size_t portLimit = 50, double windowSeconds = 3.0)
        : limit_(portLimit), window_(windowSeconds) {}

    std::optional<Alert> evaluate(const Packet& p) override {
        if (p.protocol != Protocol::TCP && p.protocol != Protocol::UDP) return std::nullopt;
        // A SYN-ACK is a server's reply, so it is not counted as probing.
        if (p.protocol == Protocol::TCP && (p.tcpFlags & TCP_SYN) && (p.tcpFlags & TCP_ACK))
            return std::nullopt;

        State& st = sources_.try_emplace(p.srcIp, window_).first->second;
        ++st.ports[p.destPort];
        st.events.push(p.timestamp, p.destPort, [&st](std::uint16_t oldPort) {
            auto port = st.ports.find(oldPort);
            if (--port->second == 0) st.ports.erase(port);
        });

        if (st.ports.size() < limit_) {
            if (st.ports.size() < limit_ / 2) st.inAlert = false;
            return std::nullopt;
        }
        if (st.inAlert) return std::nullopt;
        st.inAlert = true;

        char msg[200];
        std::snprintf(msg, sizeof msg, "Port scan: %s touched %zu unique ports on %s in %.3f s",
                      p.srcIp.c_str(), st.ports.size(), p.destIp.c_str(),
                      st.events.latest() - st.events.oldest());
        return Alert{p.timestamp, "PORT_SCAN", p.srcIp, p.destIp, "HIGH", msg};
    }

private:
    struct State {
        explicit State(double window) : events(window) {}
        SlidingWindowQueue events;  // one (time, destination port) per packet
        std::unordered_map<std::uint16_t, int> ports;
        bool inAlert = false;
    };

    std::size_t limit_;
    double window_;
    std::unordered_map<std::string, State> sources_;
};

}  // namespace netvanguard
