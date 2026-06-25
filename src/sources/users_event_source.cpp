#include "monitoring/sources/users_event_source.hpp"

#include <chrono>
#include <iostream>
#include <memory>
#include <thread>
#include <utility>

#include "monitoring/sources/monitors/users_monitor.hpp"

namespace monitoring {

    UsersEventSource::UsersEventSource(std::shared_ptr<IEventQueue> queue)
        : ThreadedSource(std::move(queue)),
          monitor_(std::make_unique<UsersMonitor>()) {
        std::cout << "UsersEventSource: constructed\n";
    }

    UsersEventSource::~UsersEventSource() {
        Stop();
    }

    void UsersEventSource::Run() {
        if (monitor_->Init() != 0) {
            std::cerr << "UsersEventSource: failed to init monitor\n";
            return;
        }

        while (is_running_.load()) {
            std::vector<UsersEvent> raw_events;
            monitor_->PollOnce(raw_events, 250);

            if (!raw_events.empty()) {
                for (auto& event : raw_events) {
                    queue_->Push(std::make_shared<UsersEvent>(std::move(event)));
                }
            }
            // Не спим, если были события — даём обработать их быстрее
            if (raw_events.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }

}  // namespace monitoring