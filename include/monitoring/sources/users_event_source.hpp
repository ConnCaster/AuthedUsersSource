#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include <sys/types.h>

#include "monitors/users_monitor.hpp"
#include "monitoring/event_queue/i_event_queue.hpp"
#include "monitoring/sources/threaded_source.hpp"
#include "monitoring/events/monitor_event.hpp"

namespace monitoring {

    class UsersEventSource : public ThreadedSource {
    public:
        explicit UsersEventSource(std::shared_ptr<IEventQueue> queue);
        ~UsersEventSource() override;

    protected:
        void Run() override;

    private:
        std::unique_ptr<UsersMonitor> monitor_{};
    };

}  // namespace monitoring
