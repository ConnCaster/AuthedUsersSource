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
    int result = 0;

    virtual ~MonitorEvent() = default;
};

struct AuthEvent : MonitorEvent {
    std::string path;
    std::string name;

    AuthEvent() { src_type = SourceType::Auth; }
};

inline std::string GetEventName(EventType type) {
    switch (type) {
        case EventType::Unknown:                  return "Unknown";

            // События сети
        case EventType::NetworkConnectionOpened:  return "NetworkConnectionOpened";
        case EventType::NetworkConnectionClosed:  return "NetworkConnectionClosed";

            // События файловой системы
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

        case EventType::ProcessStarted:           return "ProcessStarted";
        case EventType::ProcessExited:            return "ProcessExited";


        // События аутентификации
        case EventType::AuthLogin:                return "AuthLogin";
        case EventType::AuthLogout:               return "AuthLogout";
        case EventType::AuthLoginError:           return "AuthLoginError";
        case EventType::AuthPrivEscalation:       return "AuthPrivEscalation";

            // Cобытия пользователей/групп
        case EventType::UsersAccountCreation:    return "UsersAccountCreation";
        case EventType::UsersGroupCreation:      return "UsersGroupCreation";
        case EventType::UsersAccountChange:      return "UsersAccountChange";
        case EventType::UsersGroupChange:        return "UsersGroupChange";
        case EventType::UsersAccountRemove:      return "UsersAccountRemove";
        case EventType::UsersGroupRemove:        return "UsersGroupRemove";
        case EventType::UsersPasswordChange:     return "UsersPasswordChange";
        case EventType::UsersAccountBlock:       return "UsersAccountBlock";
        case EventType::UsersAccountUnblock:     return "UsersAccountUnblock";

    }
    return "?";
}

}  // namespace monitoring
