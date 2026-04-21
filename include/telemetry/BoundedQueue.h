// BoundedQueue.h - mutex+condvar bounded MPMC queue.
//
// Design note: we deliberately use a mutex-and-condvar queue over a lock-free
// ring for three reasons:
//   1. Correct shutdown semantics (push/pop wake up on close()) are trivial here
//      and fiddly in lock-free designs.
//   2. Contention is not the bottleneck at realistic portfolio-scale rates; the
//      parser and rule evaluation dominate a single packet's cost.
//   3. The code stays auditable. A lock-free ring would need careful memory
//      ordering justification we'd have to prove in review.
// If profiling shows the queue is the hot spot, the interface here is small
// enough to swap in an MPMC ring without touching producers or consumers.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <optional>
#include <queue>
#include <utility>

namespace ntg {

template <typename T>
class BoundedQueue {
public:
    explicit BoundedQueue(std::size_t capacity) : capacity_(capacity) {}

    BoundedQueue(const BoundedQueue&) = delete;
    BoundedQueue& operator=(const BoundedQueue&) = delete;

    // push blocks while the queue is full. Returns false if the queue was closed
    // while waiting - producers use this to exit cleanly on shutdown.
    bool push(T value) {
        std::unique_lock<std::mutex> lock(mu_);
        not_full_.wait(lock, [&] { return q_.size() < capacity_ || closed_; });
        if (closed_) return false;
        q_.push(std::move(value));
        high_watermark_ = std::max(high_watermark_, q_.size());
        not_empty_.notify_one();
        return true;
    }

    // pop blocks until an item is available or the queue is closed and drained.
    std::optional<T> pop() {
        std::unique_lock<std::mutex> lock(mu_);
        not_empty_.wait(lock, [&] { return !q_.empty() || closed_; });
        if (q_.empty()) return std::nullopt; // closed + drained
        T v = std::move(q_.front());
        q_.pop();
        not_full_.notify_one();
        return v;
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mu_);
            closed_ = true;
        }
        not_empty_.notify_all();
        not_full_.notify_all();
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mu_);
        return q_.size();
    }

    std::size_t capacity() const noexcept { return capacity_; }

    std::size_t high_watermark() const {
        std::lock_guard<std::mutex> lock(mu_);
        return high_watermark_;
    }

private:
    mutable std::mutex mu_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    std::queue<T> q_;
    std::size_t capacity_;
    std::size_t high_watermark_ = 0;
    bool closed_ = false;
};

} // namespace ntg
