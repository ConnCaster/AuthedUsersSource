#include <array>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <sys/fanotify.h>
#include <unistd.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <unordered_set>
#include <string.h>

#include "monitoring/events/monitor_event.hpp"
#include "monitoring/sources/monitors/users_monitor.hpp"

#include <cstring>

namespace monitoring {

constexpr std::size_t kBufSize = 16384;

UsersMonitor::~UsersMonitor() {
    if (fan_fd_ >= 0) {
        close(fan_fd_);
        fan_fd_ = -1;
    }
}

int UsersMonitor::MarkFiles(const uint64_t mask) const {
    for (const auto tracked_file : tracked_files_) {
        if (fanotify_mark(fan_fd_, FAN_MARK_ADD, mask, AT_FDCWD, tracked_file) < 0) {
            std::cerr << "Warning: could not mark " << tracked_file << ": " << strerror(errno) << ". Skip marking..." << std::endl;
            return errno;
        }
    }
    std::cout << "All file are marked successfully" << std::endl;
    return 0;
}

int UsersMonitor::Init() {
    const unsigned int init_flags = FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_FID;
    fan_fd_ = fanotify_init(init_flags, O_RDONLY | O_CLOEXEC | O_LARGEFILE);
    if (fan_fd_ < 0) {
        std::cerr << "Error creating fanotify: " << strerror(errno) << std::endl;
        return errno;
    }

    constexpr uint64_t mask = FAN_CLOSE_WRITE | FAN_DELETE_SELF | FAN_MOVE_SELF;
    int ret = MarkFiles(mask);
    if (ret != 0) {
        std::cerr << "Error marking in fanotify" << std::endl;
        return ret;
    }

    // last_snapshot_ = ReadSnapshot();
    return 0;
}

/*
std::vector<std::string> UsersMonitor::SplitLine(const std::string& line, char delim) {
    std::vector<std::string> tokens;
    std::string token;
    std::istringstream token_stream(line);
    while (std::getline(token_stream, token, delim)) {
        tokens.push_back(token);
    }
    return tokens;
}

std::optional<int64_t> UsersMonitor::ParseOptionalInt(const std::string& str) {
    if (str.empty() || str == "-1") {
        return std::nullopt;
    }
    try {
        return std::stoll(str);
    } catch (...) {
        return std::nullopt;
    }
}

PasswdRecord UsersMonitor::ParsePasswdLine(const std::string& line) {
    PasswdRecord rec;
    auto fields = SplitLine(line, ':');
    if (fields.size() >= 7) {
        rec.username = fields[0];
        rec.password = fields[1];
        rec.uid = static_cast<uid_t>(std::stoul(fields[2]));
        rec.gid = static_cast<gid_t>(std::stoul(fields[3]));
        rec.gecos = fields[4];
        rec.home_directory = fields[5];
        rec.shell = fields[6];
    }
    return rec;
}

ShadowRecord UsersMonitor::ParseShadowLine(const std::string& line) {
    ShadowRecord rec;
    auto fields = SplitLine(line, ':');
    if (fields.size() >= 1) {
        rec.username = fields[0];
    }
    if (fields.size() >= 2) {
        rec.password = fields[1];
    }
    if (fields.size() >= 3) rec.last_password_change = ParseOptionalInt(fields[2]);
    if (fields.size() >= 4) rec.minimum_password_age = ParseOptionalInt(fields[3]);
    if (fields.size() >= 5) rec.maximum_password_age = ParseOptionalInt(fields[4]);
    if (fields.size() >= 6) rec.warning_period = ParseOptionalInt(fields[5]);
    if (fields.size() >= 7) rec.inactivity_period = ParseOptionalInt(fields[6]);
    if (fields.size() >= 8) rec.expiration_date = ParseOptionalInt(fields[7]);
    if (fields.size() >= 9) rec.reserved = ParseOptionalInt(fields[8]);
    return rec;
}

GroupRecord UsersMonitor::ParseGroupLine(const std::string& line) {
    GroupRecord rec;
    auto fields = SplitLine(line, ':');
    if (fields.size() >= 1) {
        rec.groupname = fields[0];
    }
    if (fields.size() >= 2) {
        rec.password = fields[1];
    }
    if (fields.size() >= 3) {
        rec.gid = static_cast<gid_t>(std::stoul(fields[2]));
    }
    if (fields.size() >= 4 && !fields[3].empty()) {
        rec.members = SplitLine(fields[3], ',');
    }
    return rec;
}

UsersSnapshot UsersMonitor::ReadSnapshot() {
    UsersSnapshot snap;

    // Чтение /etc/passwd
    {
        std::ifstream file(kPasswdPath);
        if (file.is_open()) {
            std::string line;
            while (std::getline(file, line)) {
                if (line.empty() || line[0] == '#') continue;
                auto rec = ParsePasswdLine(line);
                if (!rec.username.empty()) {
                    snap.passwd_records[rec.username] = std::move(rec);
                }
            }
        }
    }

    // Чтение /etc/shadow (требует root)
    {
        std::ifstream file(kShadowPath);
        if (file.is_open()) {
            std::string line;
            while (std::getline(file, line)) {
                if (line.empty() || line[0] == '#') continue;
                auto rec = ParseShadowLine(line);
                if (!rec.username.empty()) {
                    snap.shadow_records[rec.username] = std::move(rec);
                }
            }
        }
    }

    // Чтение /etc/group
    {
        std::ifstream file(kGroupPath);
        if (file.is_open()) {
            std::string line;
            while (std::getline(file, line)) {
                if (line.empty() || line[0] == '#') continue;
                auto rec = ParseGroupLine(line);
                if (!rec.groupname.empty()) {
                    snap.group_records[rec.groupname] = std::move(rec);
                }
            }
        }
    }

    return snap;
}

std::optional<EventType> UsersMonitor::ClassifyPasswdChange(
    const std::string& username,
    const std::optional<PasswdRecord>& old_rec,
    const std::optional<PasswdRecord>& new_rec)
{
    if (!old_rec.has_value() && new_rec.has_value()) {
        return EventType::UsersAccountCreation;
    }
    if (old_rec.has_value() && !new_rec.has_value()) {
        return EventType::UsersAccountRemove;
    }
    if (old_rec.has_value() && new_rec.has_value()) {
        if (!(*old_rec == *new_rec)) {
            return EventType::UsersAccountChange;
        }
    }
    return std::nullopt;
}

std::optional<EventType> UsersMonitor::ClassifyShadowChange(
    const std::string& username,
    const std::optional<ShadowRecord>& old_rec,
    const std::optional<ShadowRecord>& new_rec)
{
    if (!old_rec.has_value() && new_rec.has_value()) {
        // Новый запись в shadow обычно сопровождает создание аккаунта,
        // но если пароль изменился — это смена пароля
        if (new_rec->password != "*" && new_rec->password != "!" &&
            new_rec->password != "!!") {
            return EventType::UsersPasswordChange;
        }
        return EventType::UsersAccountCreation;
    }
    if (old_rec.has_value() && !new_rec.has_value()) {
        return EventType::UsersAccountRemove;
    }
    if (old_rec.has_value() && new_rec.has_value()) {
        if (!(*old_rec == *new_rec)) {
            // Если изменился только пароль — это смена пароля
            if (old_rec->password != new_rec->password &&
                old_rec->username == new_rec->username) {
                // Дополнительная проверка: если старый пароль был "заблокирован",
                // а новый — нет, или наоборот
                if ((old_rec->password == "*" || old_rec->password == "!" || old_rec->password == "!!") !=
                    (new_rec->password == "*" || new_rec->password == "!" || new_rec->password == "!!")) {
                    return (new_rec->password == "*" || new_rec->password == "!" || new_rec->password == "!!")
                        ? EventType::UsersAccountBlock
                        : EventType::UsersAccountUnblock;
                }
                return EventType::UsersPasswordChange;
            }
            return EventType::UsersAccountChange;
        }
    }
    return std::nullopt;
}

std::optional<EventType> UsersMonitor::ClassifyGroupChange(
    const std::string& groupname,
    const std::optional<GroupRecord>& old_rec,
    const std::optional<GroupRecord>& new_rec)
{
    if (!old_rec.has_value() && new_rec.has_value()) {
        return EventType::UsersGroupCreation;
    }
    if (old_rec.has_value() && !new_rec.has_value()) {
        return EventType::UsersGroupRemove;
    }
    if (old_rec.has_value() && new_rec.has_value()) {
        if (!(*old_rec == *new_rec)) {
            return EventType::UsersGroupChange;
        }
    }
    return std::nullopt;
}*/

void UsersMonitor::DiffSnapshots(
    const UsersSnapshot& old_snap,
    const UsersSnapshot& new_snap,
    pid_t pid,
    std::vector<UsersEvent>& events)
{
    std::cerr << "DEBUG[Diff]: Comparing snapshots:\n";
    std::cerr << "  old: passwd=" << old_snap.passwd_records.size()
              << " shadow=" << old_snap.shadow_records.size()
              << " group=" << old_snap.group_records.size() << "\n";
    std::cerr << "  new: passwd=" << new_snap.passwd_records.size()
              << " shadow=" << new_snap.shadow_records.size()
              << " group=" << new_snap.group_records.size() << "\n";

    /*auto create_event = [&](EventType type, const std::string& path, const std::string& entity_name) {
        UsersEvent event;
        event.pid = pid;
        event.ppid = 0;
        event.timestamp = std::chrono::system_clock::now();
        event.src_type = SourceType::Users;
        event.type = type;
        event.result = 0;
        event.path = path;
        event.name = entity_name;

        std::cerr << "DEBUG[Event]: CREATED type=" << static_cast<int>(type)
                  << " path=" << path << " name=" << entity_name << "\n";

        return event;
    };

    // === passwd ===
    {
        std::unordered_set<std::string> all_keys;
        for (const auto& [k, _] : old_snap.passwd_records) all_keys.insert(k);
        for (const auto& [k, _] : new_snap.passwd_records) all_keys.insert(k);

        for (const auto& key : all_keys) {
            auto old_it = old_snap.passwd_records.find(key);
            auto new_it = new_snap.passwd_records.find(key);

            std::optional<PasswdRecord> old_rec, new_rec;
            if (old_it != old_snap.passwd_records.end()) old_rec = old_it->second;
            if (new_it != new_snap.passwd_records.end()) new_rec = new_it->second;

            if (old_rec.has_value() != new_rec.has_value()) {
                std::cerr << "DEBUG[passwd]: User '" << key << "' "
                          << (old_rec.has_value() ? "REMOVED" : "ADDED") << "\n";
            } else if (old_rec.has_value() && new_rec.has_value() && !(*old_rec == *new_rec)) {
                std::cerr << "DEBUG[passwd]: User '" << key << "' CHANGED\n";
            }

            if (auto et = ClassifyPasswdChange(key, old_rec, new_rec)) {
                events.push_back(create_event(*et, kPasswdPath, key));
            }
        }
    }

    // === shadow === (аналогично, с отладкой)
    {
        std::unordered_set<std::string> all_keys;
        for (const auto& [k, _] : old_snap.shadow_records) all_keys.insert(k);
        for (const auto& [k, _] : new_snap.shadow_records) all_keys.insert(k);

        for (const auto& key : all_keys) {
            auto old_it = old_snap.shadow_records.find(key);
            auto new_it = new_snap.shadow_records.find(key);

            std::optional<ShadowRecord> old_rec, new_rec;
            if (old_it != old_snap.shadow_records.end()) old_rec = old_it->second;
            if (new_it != new_snap.shadow_records.end()) new_rec = new_it->second;

            if (auto et = ClassifyShadowChange(key, old_rec, new_rec)) {
                // Пропускаем, если уже есть событие из passwd (кроме смены пароля)
                bool passwd_exists = std::any_of(events.begin(), events.end(),
                    [&](const UsersEvent& e) { return e.name == key && e.path == kPasswdPath; });

                bool is_password_related = (*et == EventType::UsersPasswordChange ||
                                           *et == EventType::UsersAccountBlock ||
                                           *et == EventType::UsersAccountUnblock);

                if (!passwd_exists || is_password_related) {
                    events.push_back(create_event(*et, kShadowPath, key));
                }
            }
        }
    }

    // === group === (аналогично)
    {
        std::unordered_set<std::string> all_keys;
        for (const auto& [k, _] : old_snap.group_records) all_keys.insert(k);
        for (const auto& [k, _] : new_snap.group_records) all_keys.insert(k);

        for (const auto& key : all_keys) {
            auto old_it = old_snap.group_records.find(key);
            auto new_it = new_snap.group_records.find(key);

            std::optional<GroupRecord> old_rec, new_rec;
            if (old_it != old_snap.group_records.end()) old_rec = old_it->second;
            if (new_it != new_snap.group_records.end()) new_rec = new_it->second;

            if (auto et = ClassifyGroupChange(key, old_rec, new_rec)) {
                events.push_back(create_event(*et, kGroupPath, key));
            }
        }
    }
    */

    std::cerr << "DEBUG[Diff]: Generated " << events.size() << " events\n";

}

void UsersMonitor::PollOnce(std::vector<UsersEvent>& events, int timeout_ms) {
    if (fan_fd_ < 0) {
        std::cerr << "Error starting reading from fanotify descriptor. It's not created" << std::endl;
        return;
    }

    pollfd poll_fd{};
    poll_fd.fd = fan_fd_;
    poll_fd.events = POLLIN;

    errno = 0;
    const int poll_rc = poll(&poll_fd, 1, timeout_ms);
    if (poll_rc < 0) {
        const int saved_errno = errno;
        if (saved_errno == EINTR) {
            // Прервано сигналом — нормально, просто повторим позже
            // ISS_DEBUG("poll() interrupted by signal");
            std::cout << "poll() interrupted by signal" << std::endl;
            return;
        }
        // ISS_ERROR("poll() failed: '{}' (errno={}, fan_fd_={}, revents=0x{:x})",
        //           std::strerror(saved_errno), saved_errno, fan_fd_, pfd.revents);
        std::cerr << "poll() failed: '" << std::strerror(saved_errno) << "' (errno=" << saved_errno << ")" << std::endl;
        return;
    }

    if (poll_rc == 0) {
        // Таймаут — событий нет, это НОРМАЛЬНОЕ поведение
        // ISS_TRACE("poll() timeout, no events");
        // std::cout << "poll() timeout, no events" << std::endl;
        return;
    }

    // poll_rc > 0: есть готовые события, проверяем флаги
    if (poll_fd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        // ISS_ERROR("fanotify fd in error state: revents=0x{:x}", poll_fd.revents);
        std::cerr << "fanotify fd in error state" << std::endl;
        return;
    }

    // fanotify отдает в буфер не одно, а пачку событий, а может даже несколько пачек...
    char buffer[kBufSize];

    // ... поэтому в цикле пачки читаем, пока не закончатся данные в дескрипторе
    for (;;) {
        const ssize_t len = read(fan_fd_, buffer, sizeof(buffer));
        if (len < 0) {
            if (errno == EAGAIN || errno == EINTR) {   // read - блокирующий, но fan_fd_ - неблокирующий, поэтому можем получить EAGAIN, когда закончились данные
                return;
            }
            // ISS_ERROR("Reading from fanotify descriptor error: '{}'", strerror(errno));
            std::cerr << "read from fanotify descriptor error: '" << strerror(errno) << "'" << std::endl;
            return;
        }

        // проверка на всякий случай, если не пришел EAGAIN или EINTR
        if (len == 0) {
            return;
        }

        /* берем первые metadata внутри буфера (пачки метадат)
        *   event_len    -> размер всего события
        *   metadata_len -> размер основной metadata-части
        *   vers         -> версия структуры
        *   mask         -> какие события произошли
        *   pid          -> PID процесса
        *   fd           -> fd объекта или специальное значение в FID-режиме
        */
        auto* metadata = reinterpret_cast<fanotify_event_metadata*>(buffer);
        ssize_t remain = len;

        /*
        * - в буфере ещё есть корректное событие?
        * - достаточно ли байт для чтения metadata?
        * - не вылезаем ли за пределы len?
        */
        std::cout << "====================================" << std::endl;
        while (FAN_EVENT_OK(metadata, remain)) {
            auto close_fd = [&metadata]() {
                if (metadata->fd >= 0) {
                    close(metadata->fd);
                }
            };
            /* Защитная проверка ABI
             * Если ядро вернуло структуру другой версии, значит формат metadata может отличаться
             */
            if (metadata->vers != FANOTIFY_METADATA_VERSION) {
                // ISS_ERROR("fanotify metadata version mismatch");
                std::cerr << "fanotify metadata version mismatch" << std::endl;
                return;
            }

            if (metadata->mask & FAN_Q_OVERFLOW) {
                // ISS_ERROR("fanotify queue overflow");
                std::cerr << "fanotify queue overflow" << std::endl;
                return;
            }

            // ================== Process Event ============================
            UsersSnapshot new_snapshot{};
            if (metadata->mask & FAN_CLOSE_WRITE) {
                std::cout << "Event: FAN_CLOSE_WRITE pid=" << metadata->pid << std::endl;

                new_snapshot = ReadSnapshot();
                // DiffSnapshots(last_snapshot_, new_snapshot, metadata->pid, events);
                // last_snapshot_ = std::move(new_snapshot);
            }

            if (metadata->mask & FAN_DELETE_SELF) {
                std::cout << "Event: FAN_DELETE_SELF pid=" << metadata->pid << std::endl;
                std::cout << "REmark files" << std::endl;
                constexpr uint64_t mask = FAN_CLOSE_WRITE | FAN_DELETE_SELF | FAN_MOVE_SELF;
                int ret = MarkFiles(mask);
                if (ret != 0) {
                    std::cerr << "REmark files error" << std::endl;
                    close_fd();
                    break;
                }
                // new_snapshot = ReadSnapshot();
                // DiffSnapshots(last_snapshot_, new_snapshot, metadata->pid, events);
                // last_snapshot_ = std::move(new_snapshot);
            }

            if (metadata->mask & FAN_MOVE_SELF) {
                std::cout << "Event: FAN_MOVE_SELF pid=" << metadata->pid << std::endl;

                // new_snapshot = ReadSnapshot();
                // DiffSnapshots(last_snapshot_, new_snapshot, metadata->pid, events);
                // last_snapshot_ = std::move(new_snapshot);
            }

            close_fd();
            // ==============================================================

            metadata = FAN_EVENT_NEXT(metadata, remain);  // переход к следующему событию в пачке
        }
    }
}

bool IsTrackedPath(const std::string& path) {
    return path == kPasswdPath || path == kShadowPath || path == kGroupPath;
}

}  // namespace monitoring