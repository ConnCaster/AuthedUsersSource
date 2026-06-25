#pragma once

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "monitoring/events/monitor_event.hpp"

namespace monitoring {

inline constexpr auto kDefaultAudispSocketPath = "/tmp/edr.socket"; // "/tmp/edr.socket"; /var/run/audispd_events

struct AuthSourceConfig {
    std::string socket_path = kDefaultAudispSocketPath;
    int poll_timeout_ms = 250;
    int reconnect_delay_ms = 1000;
    bool auto_reconnect = true;
};

struct AuditRecord {
    std::string type;
    std::string audit_serial;
    std::string raw;
    std::unordered_map<std::string, std::string> fields;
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

    void PollOnce(std::vector<AuthEvent>& events, int timeout_ms);

    // Открыто для unit-тестов: парсер и классификатор не зависят от сокета.
    static AuditRecord ParseAuditLine(const std::string& line);
    static std::optional<AuthEvent> TryBuildEventFromAuditLine(const std::string& line);
    static std::optional<EventType> ClassifyAuditRecord(const AuditRecord& record);

private:
    int Connect();
    void ReadAvailable(std::vector<AuthEvent>& events);
    void ProcessBufferedLines(std::vector<AuthEvent>& events);

    static bool IsPrivilegeExecutable(const AuditRecord& record);
    static std::string Field(const AuditRecord& record, const std::string& key);

private:
    AuthSourceConfig config_{};
    int socket_fd_{-1};
    std::string read_buffer_;
};

}  // namespace monitoring
