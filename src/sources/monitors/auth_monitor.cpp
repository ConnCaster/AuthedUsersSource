#include "monitoring/sources/monitors/auth_monitor.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace monitoring {
namespace {

constexpr std::size_t kReadBufSize = 16 * 1024;

std::string Trim(std::string_view value) {
    std::size_t begin = 0;
    while (begin < value.size() && std::isspace(static_cast<unsigned char>(value[begin]))) {
        ++begin;
    }

    std::size_t end = value.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(value[end - 1]))) {
        --end;
    }

    return std::string(value.substr(begin, end - begin));
}

std::string ToLower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string ToUpper(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::toupper(ch));
    });
    return value;
}

std::string BaseName(std::string value) {
    value = Trim(value);
    if (value.empty()) {
        return value;
    }
    const auto slash = value.find_last_of('/');
    if (slash != std::string::npos) {
        value = value.substr(slash + 1);
    }
    return ToLower(value);
}

bool IsSuccess(const std::string& result) {
    const auto value = ToLower(result);
    return value == "success" || value == "yes" || value == "1" || value == "true";
}

bool IsFailure(const std::string& result) {
    const auto value = ToLower(result);
    return value == "failed" || value == "fail" || value == "no" || value == "0" || value == "false";
}

bool LooksLikeHex(const std::string& value) {
    return value.size() >= 2 && value.size() % 2 == 0 &&
           std::all_of(value.begin(), value.end(), [](unsigned char ch) {
               return std::isxdigit(ch) != 0;
           });
}

std::string DecodeAuditHex(const std::string& value) {
    if (!LooksLikeHex(value)) {
        return value;
    }

    std::string decoded;
    decoded.reserve(value.size() / 2);
    for (std::size_t i = 0; i + 1 < value.size(); i += 2) {
        const auto byte = value.substr(i, 2);
        char* end_ptr = nullptr;
        const long number = std::strtol(byte.c_str(), &end_ptr, 16);
        if (end_ptr == nullptr || *end_ptr != '\0' || number < 0 || number > 255) {
            return value;
        }
        decoded.push_back(static_cast<char>(number));
    }
    return decoded;
}

pid_t ParsePid(const std::string& value) {
    if (value.empty() || value == "?") {
        return 0;
    }
    try {
        return static_cast<pid_t>(std::stol(value));
    } catch (...) {
        return 0;
    }
}

void ParseAuditId(const std::string& value, AuditRecord& record) {
    const auto open = value.find("audit(");
    if (open == std::string::npos) {
        return;
    }

    const auto colon = value.find(':', open);
    const auto close = value.find(')', colon == std::string::npos ? open : colon);
    if (colon == std::string::npos || close == std::string::npos || close <= colon + 1) {
        return;
    }

    record.audit_serial = value.substr(colon + 1, close - colon - 1);
}

std::vector<std::pair<std::string, std::string>> ParseKeyValuePairs(std::string_view text) {
    std::vector<std::pair<std::string, std::string>> result;
    std::size_t i = 0;

    while (i < text.size()) {
        while (i < text.size() && (std::isspace(static_cast<unsigned char>(text[i])) || text[i] == ':')) {
            ++i;
        }
        if (i >= text.size()) {
            break;
        }

        const std::size_t key_begin = i;
        while (i < text.size()) {
            const char ch = text[i];
            if (std::isalnum(static_cast<unsigned char>(ch)) || ch == '_' || ch == '-') {
                ++i;
                continue;
            }
            break;
        }

        if (i == key_begin || i >= text.size() || text[i] != '=') {
            while (i < text.size() && !std::isspace(static_cast<unsigned char>(text[i]))) {
                ++i;
            }
            continue;
        }

        std::string key(text.substr(key_begin, i - key_begin));
        ++i;  // '='

        std::string value;
        if (i < text.size() && (text[i] == '\'' || text[i] == '"')) {
            const char quote = text[i++];
            while (i < text.size()) {
                const char ch = text[i++];
                if (ch == quote) {
                    break;
                }
                value.push_back(ch);
            }
        } else {
            const std::size_t value_begin = i;
            while (i < text.size() && !std::isspace(static_cast<unsigned char>(text[i]))) {
                ++i;
            }
            value = std::string(text.substr(value_begin, i - value_begin));
        }

        result.emplace_back(std::move(key), std::move(value));
    }

    return result;
}

void AddParsedField(AuditRecord& record, const std::string& key, const std::string& value) {
    if (key == "type") {
        record.type = value;
        return;
    }

    if (key == "msg" && value.rfind("audit(", 0) == 0) {
        record.fields["audit_msg"] = value;
        ParseAuditId(value, record);
        return;
    }

    if (key == "msg") {
        record.fields["message"] = value;
        for (const auto& nested : ParseKeyValuePairs(value)) {
            // Внутренние поля msg='op=... acct=... res=...' важнее, чем
            // служебная оболочка msg=audit(...). Остальные верхнеуровневые
            // поля не затираем без необходимости.
            record.fields[nested.first] = nested.second;
        }
        return;
    }

    record.fields[key] = value;
}

std::string FirstNonEmpty(std::initializer_list<std::string> values) {
    for (const auto& value : values) {
        if (!value.empty() && value != "?") {
            return value;
        }
    }
    return {};
}

std::string ActionName(EventType type) {
    return GetEventName(type);
}

}  // namespace

AuthMonitor::AuthMonitor(AuthSourceConfig config)
    : config_(std::move(config)) {}

AuthMonitor::~AuthMonitor() {
    Close();
}

void AuthMonitor::SetConfig(AuthSourceConfig config) {
    if (IsConnected()) {
        throw std::logic_error("AuthMonitor::SetConfig() is not allowed while socket is connected");
    }
    config_ = std::move(config);
}

const AuthSourceConfig& AuthMonitor::GetConfig() const {
    return config_;
}

int AuthMonitor::Init() {
    Close();
    return Connect();
}

void AuthMonitor::Close() {
    if (socket_fd_ >= 0) {
        close(socket_fd_);
        socket_fd_ = -1;
    }
    read_buffer_.clear();
}

bool AuthMonitor::IsConnected() const {
    return socket_fd_ >= 0;
}

int AuthMonitor::Connect() {
    if (config_.socket_path.empty()) {
        return EINVAL;
    }
    if (config_.socket_path.size() >= sizeof(sockaddr_un::sun_path)) {
        return ENAMETOOLONG;
    }

    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return errno;
    }

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, config_.socket_path.c_str(), sizeof(addr.sun_path) - 1);

    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        const int saved_errno = errno;
        close(fd);
        return saved_errno;
    }

    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        const int saved_errno = errno;
        close(fd);
        return saved_errno;
    }

    socket_fd_ = fd;
    return 0;
}

void AuthMonitor::PollOnce(std::vector<AuthEvent>& events, int timeout_ms) {
    if (!IsConnected()) {
        const int rc = Connect();
        if (rc != 0) {
            return;
        }
    }

    pollfd pfd{};
    pfd.fd = socket_fd_;
    pfd.events = POLLIN | POLLHUP | POLLERR;

    const int poll_rc = poll(&pfd, 1, timeout_ms);
    if (poll_rc < 0) {
        if (errno == EINTR) {
            return;
        }
        std::cerr << "AuthMonitor: poll() failed: " << std::strerror(errno) << '\n';
        Close();
        return;
    }

    if (poll_rc == 0) {
        return;
    }

    if (pfd.revents & POLLIN) {
        ReadAvailable(events);
    }

    if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
        ProcessBufferedLines(events);
        Close();
    }
}

void AuthMonitor::ReadAvailable(std::vector<AuthEvent>& events) {
    char buffer[kReadBufSize];

    for (;;) {
        const ssize_t bytes_read = read(socket_fd_, buffer, sizeof(buffer));
        if (bytes_read > 0) {
            read_buffer_.append(buffer, static_cast<std::size_t>(bytes_read));
            ProcessBufferedLines(events);
            continue;
        }

        if (bytes_read == 0) {
            ProcessBufferedLines(events);
            Close();
            return;
        }

        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
            return;
        }

        std::cerr << "AuthMonitor: read() failed: " << std::strerror(errno) << '\n';
        Close();
        return;
    }
}

void AuthMonitor::ProcessBufferedLines(std::vector<AuthEvent>& events) {
    for (;;) {
        const auto pos = read_buffer_.find('\n');
        if (pos == std::string::npos) {
            break;
        }

        auto line = read_buffer_.substr(0, pos);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        read_buffer_.erase(0, pos + 1);

        if (auto event = TryBuildEventFromAuditLine(line)) {
            events.push_back(std::move(*event));
        }
    }
}

AuditRecord AuthMonitor::ParseAuditLine(const std::string& line) {
    AuditRecord record;
    record.raw = line;

    for (const auto& [key, value] : ParseKeyValuePairs(line)) {
        AddParsedField(record, key, value);
    }

    return record;
}

std::string AuthMonitor::Field(const AuditRecord& record, const std::string& key) {
    const auto it = record.fields.find(key);
    if (it == record.fields.end()) {
        return {};
    }
    return it->second;
}

bool AuthMonitor::IsPrivilegeExecutable(const AuditRecord& record) {
    const auto exe = BaseName(FirstNonEmpty({Field(record, "exe"), Field(record, "comm"), Field(record, "proctitle")}));
    if (exe == "su" || exe == "sudo" || exe == "sudoedit") {
        return true;
    }

    const auto command = ToLower(DecodeAuditHex(FirstNonEmpty({Field(record, "cmd"), Field(record, "command")})));
    if (command == "sudo" || command.rfind("sudo ", 0) == 0 ||
        command == "su" || command.rfind("su ", 0) == 0) {
        return true;
    }

    return false;
}

std::optional<EventType> AuthMonitor::ClassifyAuditRecord(const AuditRecord& record) {
    const auto type = ToUpper(record.type);
    const auto op = ToLower(Field(record, "op"));
    const auto res = FirstNonEmpty({Field(record, "res"), Field(record, "result"), Field(record, "success")});
    const bool failed = IsFailure(res);
    const bool success = IsSuccess(res);
    const bool priv_exe = IsPrivilegeExecutable(record);

    if (type == "USER_AUTH" && failed) {
        return EventType::AuthLoginError;
    }

    if ((type == "USER_LOGIN" || type == "LOGIN") && failed) {
        return EventType::AuthLoginError;
    }

    if (type == "USER_AUTH" && success && priv_exe) {
        return EventType::AuthPrivEscalation;
    }

    if ((type == "CRED_ACQ" || type == "CRED_REFR") && success && priv_exe) {
        return EventType::AuthPrivEscalation;
    }

    if (type == "USER_CMD" && !failed) {
        // USER_CMD обычно появляется для команд, выполненных через sudo. Если
        // audit-строка содержит cmd без exe/comm, все равно считаем ее
        // событием повышения привилегий с командой в контексте.
        if (priv_exe || !Field(record, "cmd").empty()) {
            return EventType::AuthPrivEscalation;
        }
    }

    if (type == "ANOM_ROOT_TRANS") {
        return EventType::AuthPrivEscalation;
    }

    if ((type == "USER_START" || type == "CRED_ACQ") && success && op.find("session_open") != std::string::npos && priv_exe) {
        return EventType::AuthPrivEscalation;
    }

    if ((type == "USER_LOGIN" || type == "LOGIN") && success) {
        return EventType::AuthLogin;
    }

    if (type == "USER_START" && success && op.find("session_open") != std::string::npos) {
        return EventType::AuthLogin;
    }

    if (type == "USER_LOGOUT" || type == "USER_END") {
        return EventType::AuthLogout;
    }

    return std::nullopt;
}

std::optional<AuthEvent> AuthMonitor::TryBuildEventFromAuditLine(const std::string& line) {
    const auto trimmed = Trim(line);
    if (trimmed.empty()) {
        return std::nullopt;
    }

    auto record = ParseAuditLine(trimmed);
    const auto event_type = ClassifyAuditRecord(record);
    if (!event_type.has_value()) {
        return std::nullopt;
    }

    AuthEvent event;
    event.timestamp = std::chrono::system_clock::now();
    event.type = *event_type;
    event.pid = ParsePid(Field(record, "pid"));
    event.ppid = ParsePid(Field(record, "ppid"));
    event.result = (*event_type == EventType::AuthLoginError) ? 1 : 0;

    event.audit_type = record.type;
    event.audit_serial = record.audit_serial;
    event.action = ActionName(*event_type);
    event.exe = FirstNonEmpty({Field(record, "exe"), Field(record, "comm")});
    event.path = event.exe;
    event.name = FirstNonEmpty({Field(record, "acct"), Field(record, "user"), Field(record, "id"), Field(record, "auid"), Field(record, "uid")});
    event.command = DecodeAuditHex(FirstNonEmpty({Field(record, "cmd"), Field(record, "command")}));
    event.terminal = Field(record, "terminal");
    event.hostname = Field(record, "hostname");
    event.address = FirstNonEmpty({Field(record, "addr"), Field(record, "host")});
    event.raw = record.raw;

    return event;
}

}  // namespace monitoring
