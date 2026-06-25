#include <chrono>
#include <csignal>
#include <iostream>
#include <memory>
#include <thread>

#include "monitoring/event_queue/event_queue.hpp"
#include "monitoring/events/monitor_event.hpp"
#include "monitoring/sources/users_event_source.hpp"

volatile std::sig_atomic_t g_stop = 0;

void OnSignal(int) {
    g_stop = 1;
}

int main() {
    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);

    auto queue = std::make_shared<monitoring::EventQueue>(4096);
    monitoring::UsersEventSource source(queue);

    const int rc = source.Start();
    if (rc != 0) {
        std::cerr << "source.Start() failed: " << rc << '\n';
        return 1;
    }

    std::cerr << "main: entering event loop\n";

    // Неблокирующий цикл с TryPop()
    while (!g_stop) {
        auto event = queue->TryPop();  // ← НЕ блокирует

        if (event) {
            if (event->src_type != monitoring::SourceType::Users) {
                continue;
            }

            auto users_event = std::static_pointer_cast<monitoring::UsersEvent>(event);
            std::cout << "UsersEvent"
                      << " pid=" << users_event->pid
                      << " ppid=" << users_event->ppid
                      << " type=" << monitoring::GetEventName(users_event->type)
                      << " result=" << users_event->result
                      << " path=" << users_event->path
                      << " name=" << users_event->name
                      << '\n';
        } else {
            // Нет событий — короткая пауза, чтобы не грузить CPU
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    std::cerr << "main: stopping source and queue\n";

    // Корректная остановка
    source.Stop();
    queue->Shutdown();  // Разблокирует любые ожидающие Pop() в других потоках

    // Дренаж очереди: выводим оставшиеся события
    while (auto event = queue->TryPop()) {
        if (event->src_type == monitoring::SourceType::Users) {
            auto users_event = std::static_pointer_cast<monitoring::UsersEvent>(event);
            std::cout << "UsersEvent (drain) name=" << users_event->name << '\n';
        }
    }

    std::cerr << "main: exiting\n";
    return 0;
}