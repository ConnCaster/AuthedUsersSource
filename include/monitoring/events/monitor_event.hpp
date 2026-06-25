#pragma once

#include <chrono>
#include <string>
#include <sys/types.h>

namespace monitoring {

enum class SourceType {
    Network,
    Fs,
    Process,
    Auth,
    Users
};

enum class EventType : int {
    Unknown = 0,

    // Network
    NetworkConnectionOpened = 100,
    NetworkConnectionClosed,

    // Fs
    FsFileCreation = 200,
    FsDirCreation,
    FsFileRead,
    FsDirRead,
    FsFileChange,
    FsFileRemove,
    FsDirRemove,
    FsFileRename,
    FsDirRename,
    FsFileMove,
    FsDirMove,

    // Process
    ProcessStarted = 300,
    ProcessExited,

    // Auth
    AuthLogin = 400,
    AuthLogout,
    AuthLoginError,
    AuthPrivEscalation,

    // Users
    UsersAccountCreation = 500,
    UsersGroupCreation,
    UsersAccountChange,
    UsersGroupChange,
    UsersAccountRemove,
    UsersGroupRemove,
    UsersPasswordChange,
    UsersAccountBlock,
    UsersAccountUnblock
};

struct MonitorEvent {
    pid_t pid = 0;
    pid_t ppid = 0;
    std::chrono::system_clock::time_point timestamp{};
    SourceType src_type = SourceType::Process;
    EventType type = EventType::Unknown;
    int result = 0;  // 0 - success/unknown, 1 - failed

    virtual ~MonitorEvent() = default;
};

struct AuthEvent : MonitorEvent {
    // Специфичные поля auth-события. Остальные обязательные поля
    // pid/ppid/timestamp/src_type/type/result берутся из MonitorEvent.
    std::string path;        // исполняемый файл: audit поле exe/comm
    std::string user;        // учетная запись/пользователь: acct/user/id/auid/uid
    std::string audit_type;  // исходный audit type: USER_AUTH, USER_LOGIN, ...
    std::string terminal;    // terminal из audit-события
    std::string hostname;    // hostname из audit-события

    AuthEvent() { src_type = SourceType::Auth; }
};

inline std::string GetEventName(EventType type) {
    switch (type) {
        case EventType::Unknown:                  return "Unknown";

        // Network
        case EventType::NetworkConnectionOpened:  return "NetworkConnectionOpened";
        case EventType::NetworkConnectionClosed:  return "NetworkConnectionClosed";

        // Fs
        case EventType::FsFileCreation:           return "FsFileCreation";
        case EventType::FsDirCreation:            return "FsDirCreation";
        case EventType::FsFileRead:               return "FsFileRead";
        case EventType::FsDirRead:                return "FsDirRead";
        case EventType::FsFileChange:             return "FsFileChange";
        case EventType::FsFileRemove:             return "FsFileRemove";
        case EventType::FsDirRemove:              return "FsDirRemove";
        case EventType::FsFileRename:             return "FsFileRename";
        case EventType::FsDirRename:              return "FsDirRename";
        case EventType::FsFileMove:               return "FsFileMove";
        case EventType::FsDirMove:                return "FsDirMove";

        // Process
        case EventType::ProcessStarted:           return "ProcessStarted";
        case EventType::ProcessExited:            return "ProcessExited";

        // Auth: внешние имена событий мониторинга.
        case EventType::AuthLogin:                return "userLogin";
        case EventType::AuthLogout:               return "userLogout";
        case EventType::AuthLoginError:           return "userAuthError";
        case EventType::AuthPrivEscalation:       return "privilegeEscalation";

        // Users
        case EventType::UsersAccountCreation:     return "UsersAccountCreation";
        case EventType::UsersGroupCreation:       return "UsersGroupCreation";
        case EventType::UsersAccountChange:       return "UsersAccountChange";
        case EventType::UsersGroupChange:         return "UsersGroupChange";
        case EventType::UsersAccountRemove:       return "UsersAccountRemove";
        case EventType::UsersGroupRemove:         return "UsersGroupRemove";
        case EventType::UsersPasswordChange:      return "UsersPasswordChange";
        case EventType::UsersAccountBlock:        return "UsersAccountBlock";
        case EventType::UsersAccountUnblock:      return "UsersAccountUnblock";
    }
    return "?";
}

}  // namespace monitoring
