#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <array>
#include <unordered_map>
#include <optional>
#include <sys/types.h>

#include "monitoring/events/monitor_event.hpp"

namespace monitoring {

inline constexpr auto kPasswdPath = "/etc/passwd";
inline constexpr auto kShadowPath = "/etc/shadow";
inline constexpr auto kGroupPath = "/etc/group";

// Структуры для парсинга файлов
struct PasswdRecord {
    std::string username;
    std::string password;  // обычно 'x'
    uid_t uid = 0;
    gid_t gid = 0;
    std::string gecos;
    std::string home_directory;
    std::string shell;

    bool operator==(const PasswdRecord& other) const {
        return username == other.username && password == other.password &&
               uid == other.uid && gid == other.gid &&
               gecos == other.gecos && home_directory == other.home_directory &&
               shell == other.shell;
    }
};

struct ShadowRecord {
    std::string username;
    std::string password;  // хеш или спец. символ
    std::optional<int64_t> last_password_change;
    std::optional<int64_t> minimum_password_age;
    std::optional<int64_t> maximum_password_age;
    std::optional<int64_t> warning_period;
    std::optional<int64_t> inactivity_period;
    std::optional<int64_t> expiration_date;
    std::optional<int64_t> reserved;

    bool operator==(const ShadowRecord& other) const {
        return username == other.username && password == other.password &&
               last_password_change == other.last_password_change &&
               minimum_password_age == other.minimum_password_age &&
               maximum_password_age == other.maximum_password_age &&
               warning_period == other.warning_period &&
               inactivity_period == other.inactivity_period &&
               expiration_date == other.expiration_date &&
               reserved == other.reserved;
    }
};

struct GroupRecord {
    std::string groupname;
    std::string password;  // обычно 'x'
    gid_t gid = 0;
    std::vector<std::string> members;

    bool operator==(const GroupRecord& other) const {
        return groupname == other.groupname && password == other.password &&
               gid == other.gid && members == other.members;
    }
};

struct UsersSnapshot {
    std::unordered_map<std::string, PasswdRecord> passwd_records;  // key: username
    std::unordered_map<std::string, ShadowRecord> shadow_records;  // key: username
    std::unordered_map<std::string, GroupRecord> group_records;    // key: groupname

    bool operator==(const UsersSnapshot& other) const {
        return passwd_records == other.passwd_records &&
               shadow_records == other.shadow_records &&
               group_records == other.group_records;
    }
};

class UsersMonitor {
public:
    UsersMonitor() = default;
    ~UsersMonitor();

    int Init();
    void PollOnce(std::vector<UsersEvent>& events, int timeout_ms);

private:
    // Чтение и парсинг файлов
    UsersSnapshot ReadSnapshot();
    PasswdRecord ParsePasswdLine(const std::string& line);
    ShadowRecord ParseShadowLine(const std::string& line);
    GroupRecord ParseGroupLine(const std::string& line);

    // // Определение типа события по изменению
    // std::optional<EventType> ClassifyPasswdChange(
    //     const std::string& username,
    //     const std::optional<PasswdRecord>& old_rec,
    //     const std::optional<PasswdRecord>& new_rec);
    //
    // std::optional<EventType> ClassifyShadowChange(
    //     const std::string& username,
    //     const std::optional<ShadowRecord>& old_rec,
    //     const std::optional<ShadowRecord>& new_rec);
    //
    // std::optional<EventType> ClassifyGroupChange(
    //     const std::string& groupname,
    //     const std::optional<GroupRecord>& old_rec,
    //     const std::optional<GroupRecord>& new_rec);

    // Вспомогательные функции
    static std::vector<std::string> SplitLine(const std::string& line, char delim);
    static std::optional<int64_t> ParseOptionalInt(const std::string& str);
    void DiffSnapshots(
        const UsersSnapshot& old_snap,
        const UsersSnapshot& new_snap,
        pid_t pid,
        std::vector<UsersEvent>& events);

    int MarkFiles(const uint64_t mask) const;

private:
    int fan_fd_{-1};
    UsersSnapshot last_snapshot_;

    const std::array<const char *, 3> tracked_files_ = {kPasswdPath, kShadowPath, kGroupPath};
};

bool IsTrackedPath(const std::string& path);

}  // namespace monitoring