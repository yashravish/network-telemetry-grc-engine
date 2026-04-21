#include "telemetry/BoundedQueue.h"

#include <gtest/gtest.h>
#include <atomic>
#include <thread>
#include <vector>

using ntg::BoundedQueue;

TEST(BoundedQueue, PushPopBasic) {
    BoundedQueue<int> q(4);
    ASSERT_TRUE(q.push(1));
    ASSERT_TRUE(q.push(2));
    EXPECT_EQ(q.size(), 2u);

    auto a = q.pop();
    auto b = q.pop();
    ASSERT_TRUE(a); ASSERT_TRUE(b);
    EXPECT_EQ(*a, 1);
    EXPECT_EQ(*b, 2);
}

TEST(BoundedQueue, CloseUnblocksConsumers) {
    BoundedQueue<int> q(4);
    std::atomic<bool> popped_null{false};
    std::thread t([&]() {
        auto v = q.pop();
        if (!v) popped_null.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    q.close();
    t.join();
    EXPECT_TRUE(popped_null.load());
}

TEST(BoundedQueue, CloseUnblocksProducerOnFull) {
    BoundedQueue<int> q(1);
    ASSERT_TRUE(q.push(42));
    std::atomic<bool> push_returned_false{false};
    std::thread t([&]() {
        bool ok = q.push(99);
        if (!ok) push_returned_false.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    q.close();
    t.join();
    EXPECT_TRUE(push_returned_false.load());
}

TEST(BoundedQueue, HighWatermarkTracksMax) {
    BoundedQueue<int> q(8);
    for (int i = 0; i < 5; ++i) ASSERT_TRUE(q.push(i));
    EXPECT_EQ(q.high_watermark(), 5u);
    (void)q.pop();
    EXPECT_EQ(q.high_watermark(), 5u); // watermark does not decrement
}

TEST(BoundedQueue, MpmcStress) {
    BoundedQueue<int> q(128);
    const int producers = 4;
    const int consumers = 4;
    const int per_producer = 10'000;
    std::atomic<int> consumed{0};
    std::vector<std::thread> ts;
    for (int i = 0; i < producers; ++i) {
        ts.emplace_back([&, i]() {
            for (int k = 0; k < per_producer; ++k) q.push(i * per_producer + k);
        });
    }
    for (int i = 0; i < consumers; ++i) {
        ts.emplace_back([&]() {
            for (;;) {
                auto v = q.pop();
                if (!v) return;
                consumed.fetch_add(1);
            }
        });
    }
    // Wait for producers.
    for (int i = 0; i < producers; ++i) ts[i].join();
    q.close();
    for (int i = producers; i < producers + consumers; ++i) ts[i].join();
    EXPECT_EQ(consumed.load(), producers * per_producer);
}
