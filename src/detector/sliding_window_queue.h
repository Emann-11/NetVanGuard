#pragma once
// FR-2.3: sliding window rate tracking.
// Keeps the timestamps (in seconds) of events that happened in the last `window` seconds.

#include <cstddef>
#include <cstdint>
#include <set>
#include <utility>

namespace netvanguard {

class SlidingWindowQueue {
public:
    explicit SlidingWindowQueue(double windowSeconds = 1.0) : window_(windowSeconds) {}

    // Adds an event. Packets can arrive out of order, so events are kept
    // sorted by time; inserting is O(log n) wherever the timestamp falls. Events older than the window are dropped.
    // An event can carry a tag (the port scan rule stores the destination port).
    // onExpire is called with the tag of every event that falls out of the window.
    void push(double timestamp) {
        push(timestamp, 0, [](std::uint16_t) {});
    }

    template <class OnExpire>
    void push(double timestamp, std::uint16_t tag, OnExpire onExpire) {
        ts_.insert({timestamp, tag});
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
        while (!ts_.empty() && ts_.begin()->first < cutoff) {
            onExpire(ts_.begin()->second);
            ts_.erase(ts_.begin());
        }
    }

    // Removes the oldest event. Returns false if the queue was empty.
    bool popOldest() {
        if (ts_.empty()) return false;
        ts_.erase(ts_.begin());
        return true;
    }

    std::size_t count() const { return ts_.size(); }
    bool empty() const { return ts_.empty(); }
    double latest() const { return latest_; }
    // Time of the oldest event still in the window (0 if empty).
    double oldest() const { return ts_.empty() ? 0.0 : ts_.begin()->first; }
    double window() const { return window_; }
    // Events per second inside the window.
    double rate() const { return window_ > 0.0 ? static_cast<double>(ts_.size()) / window_ : 0.0; }

private:
    double window_;
    double latest_ = 0.0;
    std::multiset<std::pair<double, std::uint16_t>> ts_;  // (time, tag), sorted by time
};

}  // namespace netvanguard
