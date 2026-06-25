#include <chrono>
#include <csignal>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include "monitoring/event_queue/event_queue.hpp"
#include "monitoring/events/monitor_event.hpp"
#include "monitoring/sources/auth_event_source.hpp"

namespace {

volatile std::sig_atomic_t g_stop = 0;

void OnSignal(int) {
    g_stop = 1;
}

std::string FormatTimestamp(const std::chrono::system_clock::time_point& tp) {
    const auto tt = std::chrono::system_clock::to_time_t(tp);
    std::tm tm{};
    localtime_r(&tt, &tm);

    std::ostringstream out;
    out << std::put_time(&tm, "%F %T");
    return out.str();
}

void PrintUsage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " [--socket /path/to/audispd_events]\n"
              << "Default socket: " << monitoring::kDefaultAudispSocketPath << "\n";
}

}  // namespace

int main(int argc, char** argv) {
    monitoring::AuthSourceConfig config;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "--socket" || arg == "-s") && i + 1 < argc) {
            config.socket_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            PrintUsage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << '\n';
            PrintUsage(argv[0]);
            return 2;
        }
    }

    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);

    // Пишем каждое событие сразу. Без этого stdout может буферизоваться
    // до завершения процесса, особенно при запуске из IDE, systemd, pipe/tee.
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    auto queue = std::make_shared<monitoring::EventQueue>(4096);
    monitoring::AuthEventSource source(queue, config);

    const int rc = source.Start();
    if (rc != 0) {
        std::cerr << "source.Start() failed: " << rc << '\n';
        return 1;
    }

    std::cerr << "Auth monitor started. Socket: " << config.socket_path << '\n';

    while (!g_stop) {
        auto event = queue->TryPop();
        if (!event) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }

        if (event->src_type != monitoring::SourceType::Auth) {
            continue;
        }

        auto auth_event = std::static_pointer_cast<monitoring::AuthEvent>(event);
        std::cout << "AuthEvent"
                  << " time=\"" << FormatTimestamp(auth_event->timestamp) << '"'
                  << " type=" << monitoring::GetEventName(auth_event->type)
                  << " result=" << auth_event->result
                  << " pid=" << auth_event->pid
                  << " path=\"" << auth_event->path << '"'
                  << " user=\"" << auth_event->user << '"'
                  << " audit_type=" << auth_event->audit_type
                  << " terminal=\"" << auth_event->terminal << '"'
                  << " hostname=\"" << auth_event->hostname << '"'
                  << '\n' << std::flush;
    }

    source.Stop();
    queue->Shutdown();

    while (auto event = queue->TryPop()) {
        if (event->src_type == monitoring::SourceType::Auth) {
            auto auth_event = std::static_pointer_cast<monitoring::AuthEvent>(event);
            std::cout << "AuthEvent type=" << monitoring::GetEventName(auth_event->type)
                      << " user=\"" << auth_event->user << "\"\n" << std::flush;
        }
    }

    std::cerr << "Auth monitor stopped\n";
    return 0;
}
