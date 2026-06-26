#pragma once

#include <memory>

#include "monitoring/event_queue/i_event_queue.hpp"
#include "monitoring/sources/monitors/auth_monitor.hpp"
#include "monitoring/sources/threaded_source.hpp"

namespace monitoring {

class AuthEventSource : public ThreadedSource {
public:
    explicit AuthEventSource(std::shared_ptr<IEventQueue> queue,
                             AuthSourceConfig config = {});
    ~AuthEventSource() override;

    void SetConfig(AuthSourceConfig config);

    // Источник выбирает, какие поля нормализованного RawAuthEvent становятся
    // частью события мониторинга AuthEvent.
    static AuthEvent BuildAuthEvent(const RawAuthEvent& raw_event);

protected:
    void Run() override;

private:
    AuthSourceConfig config_{};
    std::unique_ptr<AuthMonitor> monitor_{};
};

}  // namespace monitoring
