#pragma once
// PLACEHOLDER for FR-2.3 (sliding window rate tracking).
// Keeps the timestamps (in seconds) of events that happened in the last `window` seconds.
// If the team already has its own SlidingWindowQueue on dev, use that one instead.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <utility>

namespace netvanguard {

class SlidingWindowQueue {
public:
    explicit SlidingWindowQueue(double windowSeconds = 1.0) : window_(windowSeconds) {}

    // Adds an event. Packets can arrive slightly out of order, so the timestamp is
    // inserted in sorted position. Events older than the window are dropped.
    // An event can carry a tag (the port scan rule stores the destination port).
    // onExpire is called with the tag of every event that falls out of the window.
    void push(double timestamp) {
        push(timestamp, 0, [](std::uint16_t) {});
    }

    template <class OnExpire>
    void push(double timestamp, std::uint16_t tag, OnExpire onExpire) {
        auto pos = ts_.end();
        while (pos != ts_.begin() && (pos - 1)->first > timestamp) --pos;
        ts_.insert(pos, {timestamp, tag});
        if (timestamp > latest_) latest_ = timestamp;
        purgeExpired(latest_, onExpire);
    }

    // Removes events that are older than (now - window).
    void purgeExpired(double now) {
        purgeExpired(now, [](std::uint16_t) {});
    }

    template <class OnExpire>
    void purgeExpired(double now, OnExpire onExpire) {
        const double cutoff = now - window_;
        while (!ts_.empty() && ts_.front().first < cutoff) {
            onExpire(ts_.front().second);
            ts_.pop_front();
        }
    }

    // Removes the oldest event. Returns false if the queue was empty.
    bool popOldest() {
        if (ts_.empty()) return false;
        ts_.pop_front();
        return true;
    }

    std::size_t count() const { return ts_.size(); }
    bool empty() const { return ts_.empty(); }
    double latest() const { return latest_; }
    // Time of the oldest event still in the window (0 if empty).
    double oldest() const { return ts_.empty() ? 0.0 : ts_.front().first; }
    double window() const { return window_; }
    // Events per second inside the window.
    double rate() const { return window_ > 0.0 ? static_cast<double>(ts_.size()) / window_ : 0.0; }

private:
    double window_;
    double latest_ = 0.0;
    std::deque<std::pair<double, std::uint16_t>> ts_;  // (time, tag), sorted by time
};

}  // namespace netvanguard
