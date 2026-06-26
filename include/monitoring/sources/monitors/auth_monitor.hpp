#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include <sys/types.h>

#include "monitoring/events/monitor_event.hpp"

namespace monitoring {

inline constexpr auto kDefaultAudispSocketPath = "/tmp/edr.socket";

struct AuthSourceConfig {
    std::string socket_path = kDefaultAudispSocketPath;
    int poll_timeout_ms = 250;
    int reconnect_delay_ms = 1000;
    bool auto_reconnect = true;
};

struct AuditRecord {
    std::string type;
    std::unordered_map<std::string, std::string> fields;
};

struct RawAuthEvent {
    std::chrono::system_clock::time_point timestamp{};
    EventType event_type = EventType::Unknown;
    pid_t pid = 0;
    pid_t ppid = 0;
    int result = 0;

    // Уже разобранные и нормализованные поля audit-события.
    std::string path;
    std::string user;
    std::string audit_type;
    std::string terminal;
    std::string hostname;
};

class AuthMonitor {
public:
    AuthMonitor() = default;
    explicit AuthMonitor(AuthSourceConfig config);
    ~AuthMonitor();

    AuthMonitor(const AuthMonitor&) = delete;
    AuthMonitor& operator=(const AuthMonitor&) = delete;

    void SetConfig(AuthSourceConfig config);
    const AuthSourceConfig& GetConfig() const;

    int Init();
    void Close();
    bool IsConnected() const;

    void PollOnce(std::vector<RawAuthEvent>& events, int timeout_ms);

    static AuditRecord ParseAuditLine(const std::string& line);
    static std::optional<RawAuthEvent> TryBuildRawEventFromAuditLine(const std::string& line);
    static std::optional<EventType> ClassifyAuditRecord(const AuditRecord& record);

private:
    int Connect();
    void ReadAvailable(std::vector<RawAuthEvent>& events);
    void ProcessBufferedLines(std::vector<RawAuthEvent>& events, bool flush_partial = false);

    static bool IsPrivilegeExecutable(const AuditRecord& record);
    static std::string Field(const AuditRecord& record, const std::string& key);

private:
    AuthSourceConfig config_{};
    int socket_fd_{-1};
    std::string read_buffer_;
};

}  // namespace monitoring
