#include "monitoring/sources/auth_event_source.hpp"

#include <chrono>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <thread>
#include <utility>

namespace monitoring {

AuthEventSource::AuthEventSource(std::shared_ptr<IEventQueue> queue,
                                 AuthSourceConfig config)
    : ThreadedSource(std::move(queue)),
      config_(std::move(config)),
      monitor_(std::make_unique<AuthMonitor>(config_)) {}

AuthEventSource::~AuthEventSource() {
    Stop();
}

void AuthEventSource::SetConfig(AuthSourceConfig config) {
    if (is_running_.load()) {
        throw std::logic_error("AuthEventSource::SetConfig() is not allowed while source is running");
    }
    config_ = std::move(config);
    monitor_->SetConfig(config_);
}

AuthEvent AuthEventSource::BuildAuthEvent(const RawAuthEvent& raw_event) {
    AuthEvent event;

    event.timestamp = raw_event.timestamp;
    event.type = raw_event.event_type;
    event.pid = raw_event.pid;
    event.ppid = raw_event.ppid;
    event.result = raw_event.result;

    event.path = raw_event.path;
    event.user = raw_event.user;
    event.audit_type = raw_event.audit_type;
    event.terminal = raw_event.terminal;
    event.hostname = raw_event.hostname;

    return event;
}

void AuthEventSource::Run() {
    int init_rc = monitor_->Init();
    if (init_rc != 0) {
        std::cerr << "AuthEventSource: failed to connect to audisp socket '"
                  << config_.socket_path << "': " << init_rc << '\n';
        if (!config_.auto_reconnect) {
            return;
        }
    }

    while (is_running_.load()) {
        std::vector<RawAuthEvent> raw_events;
        monitor_->PollOnce(raw_events, config_.poll_timeout_ms);

        for (const auto& raw_event : raw_events) {
            queue_->Push(std::make_shared<AuthEvent>(BuildAuthEvent(raw_event)));
        }

        if (!monitor_->IsConnected() && config_.auto_reconnect) {
            std::this_thread::sleep_for(std::chrono::milliseconds(config_.reconnect_delay_ms));
        } else if (raw_events.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    }

    monitor_->Close();
}

}  // namespace monitoring
