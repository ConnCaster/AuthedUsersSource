#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "monitoring/sources/auth_event_source.hpp"
#include "monitoring/sources/monitors/auth_monitor.hpp"

namespace {

#define EXPECT_TRUE(expr) do { \
    if (!(expr)) { \
        std::cerr << __FILE__ << ':' << __LINE__ << " EXPECT_TRUE failed: " #expr "\n"; \
        return false; \
    } \
} while (false)

#define EXPECT_EQ(lhs, rhs) do { \
    const auto lhs_value = (lhs); \
    const auto rhs_value = (rhs); \
    if (!(lhs_value == rhs_value)) { \
        std::cerr << __FILE__ << ':' << __LINE__ << " EXPECT_EQ failed: " #lhs " != " #rhs "\n"; \
        return false; \
    } \
} while (false)

bool TestUserAuthFailed() {
    const std::string line =
        "type=USER_AUTH msg=audit(1710000000.001:101): pid=111 uid=0 auid=1000 ses=2 "
        "msg='op=PAM:authentication acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=? addr=10.0.0.1 terminal=ssh res=failed'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthLoginError);
    EXPECT_EQ(event->audit_type, "USER_AUTH");
    EXPECT_EQ(event->user, "alice");
    EXPECT_EQ(event->path, "/usr/sbin/sshd");
    EXPECT_EQ(event->result, 1);
    return true;
}

bool TestUserLoginSuccess() {
    const std::string line =
        "type=USER_LOGIN msg=audit(1710000000.002:102): pid=222 uid=0 auid=1000 ses=3 "
        "msg='op=login id=1000 acct=\"bob\" exe=\"/usr/sbin/sshd\" hostname=host1 addr=10.0.0.2 terminal=ssh res=success'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthLogin);
    EXPECT_EQ(monitoring::GetEventName(event->event_type), "userLogin");
    EXPECT_EQ(event->user, "bob");
    EXPECT_EQ(event->hostname, "host1");
    return true;
}

bool TestUserLogout() {
    const std::string line =
        "type=USER_LOGOUT msg=audit(1710000000.003:103): pid=333 uid=0 auid=1000 ses=3 "
        "msg='op=logout id=1000 acct=\"bob\" exe=\"/usr/sbin/sshd\" terminal=ssh res=success'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthLogout);
    EXPECT_EQ(monitoring::GetEventName(event->event_type), "userLogout");
    EXPECT_EQ(event->user, "bob");
    return true;
}

bool TestPrivilegeFromUserAuthSudo() {
    const std::string line =
        "type=USER_AUTH msg=audit(1710000000.004:104): pid=444 uid=0 auid=1000 ses=3 "
        "msg='op=PAM:authentication acct=\"root\" exe=\"/usr/bin/sudo\" terminal=/dev/pts/0 res=success'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthPrivEscalation);
    EXPECT_EQ(monitoring::GetEventName(event->event_type), "privilegeEscalation");
    EXPECT_EQ(event->path, "/usr/bin/sudo");
    EXPECT_EQ(event->user, "root");
    return true;
}

bool TestPrivilegeFromCredAcqSu() {
    const std::string line =
        "type=CRED_ACQ msg=audit(1710000000.005:105): pid=555 uid=0 auid=1000 ses=3 "
        "msg='op=PAM:setcred acct=\"root\" exe=\"/usr/bin/su\" terminal=/dev/pts/1 res=success'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthPrivEscalation);
    EXPECT_EQ(event->path, "/usr/bin/su");
    return true;
}

bool TestSessionStartLogin() {
    const std::string line =
        "type=USER_START msg=audit(1710000000.006:106): pid=666 uid=0 auid=1001 ses=4 "
        "msg='op=PAM:session_open acct=\"carol\" exe=\"/usr/sbin/sshd\" terminal=ssh res=success'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthLogin);
    EXPECT_EQ(event->user, "carol");
    return true;
}

bool TestUserCmdSudoCommand() {
    const std::string line =
        "type=USER_CMD msg=audit(1710000000.007:107): pid=777 uid=0 auid=1000 ses=5 "
        "msg='cwd=\"/home/alice\" cmd=7375646f206964 terminal=pts/0 res=success'";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(event.has_value());
    EXPECT_EQ(event->event_type, monitoring::EventType::AuthPrivEscalation);
    EXPECT_EQ(event->audit_type, "USER_CMD");
    return true;
}

bool TestIgnoreNonMatching() {
    const std::string line =
        "type=SYSCALL msg=audit(1710000000.008:108): arch=c000003e syscall=59 success=yes exe=\"/usr/bin/ls\"";

    auto event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(!event.has_value());
    return true;
}


bool TestSourceBuildAuthEventFromRawEvent() {
    const std::string line =
        "type=USER_LOGIN msg=audit(1710000000.011:111): pid=1010 uid=0 auid=1000 ses=8 "
        "msg='op=login acct=6672616e6b exe=\"/usr/sbin/sshd\" terminal=ssh hostname=host2 res=success'";

    auto raw_event = monitoring::AuthMonitor::TryBuildRawEventFromAuditLine(line);
    EXPECT_TRUE(raw_event.has_value());

    auto event = monitoring::AuthEventSource::BuildAuthEvent(*raw_event);
    EXPECT_EQ(event.type, monitoring::EventType::AuthLogin);
    EXPECT_EQ(event.audit_type, "USER_LOGIN");
    EXPECT_EQ(event.user, "frank");
    EXPECT_EQ(event.path, "/usr/sbin/sshd");
    EXPECT_EQ(event.terminal, "ssh");
    EXPECT_EQ(event.hostname, "host2");
    return true;
}

class UnixSocketFixture {
public:
    UnixSocketFixture() {
        path_ = "/tmp/auth_monitor_test_" + std::to_string(getpid()) + ".sock";
        unlink(path_.c_str());
    }

    ~UnixSocketFixture() {
        if (server_fd_ >= 0) {
            close(server_fd_);
        }
        unlink(path_.c_str());
    }

    bool Start() {
        server_fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (server_fd_ < 0) {
            std::cerr << "socket() failed: " << std::strerror(errno) << '\n';
            return false;
        }

        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path_.c_str(), sizeof(addr.sun_path) - 1);

        if (bind(server_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            std::cerr << "bind() failed: " << std::strerror(errno) << '\n';
            return false;
        }

        if (listen(server_fd_, 1) < 0) {
            std::cerr << "listen() failed: " << std::strerror(errno) << '\n';
            return false;
        }

        return true;
    }

    void SendAsync(const std::string& payload) {
        sender_ = std::thread([this, payload] {
            const int client_fd = accept(server_fd_, nullptr, nullptr);
            if (client_fd < 0) {
                return;
            }
            (void)write(client_fd, payload.data(), payload.size());
            close(client_fd);
        });
    }

    void Join() {
        if (sender_.joinable()) {
            sender_.join();
        }
    }

    const std::string& path() const { return path_; }

private:
    std::string path_;
    int server_fd_{-1};
    std::thread sender_;
};

bool TestSocketRead() {
    UnixSocketFixture fixture;
    EXPECT_TRUE(fixture.Start());

    const std::string payload =
        "type=USER_LOGIN msg=audit(1710000000.009:109): pid=999 uid=0 auid=1000 ses=6 "
        "msg='op=login acct=\"dave\" exe=\"/usr/sbin/sshd\" terminal=ssh res=success'\n";

    fixture.SendAsync(payload);

    monitoring::AuthSourceConfig config;
    config.socket_path = fixture.path();
    monitoring::AuthMonitor monitor(config);
    EXPECT_EQ(monitor.Init(), 0);

    std::vector<monitoring::RawAuthEvent> events;
    monitor.PollOnce(events, 1000);
    fixture.Join();

    EXPECT_EQ(events.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(events[0].event_type, monitoring::EventType::AuthLogin);
    EXPECT_EQ(events[0].user, "dave");
    return true;
}


bool TestSocketReadWithoutTrailingNewline() {
    UnixSocketFixture fixture;
    EXPECT_TRUE(fixture.Start());

    const std::string payload =
        "type=USER_LOGIN msg=audit(1710000000.010:110): pid=1000 uid=0 auid=1000 ses=7 "
        "msg='op=login acct=\"erin\" exe=\"/usr/sbin/sshd\" terminal=ssh res=success'";

    fixture.SendAsync(payload);

    monitoring::AuthSourceConfig config;
    config.socket_path = fixture.path();
    monitoring::AuthMonitor monitor(config);
    EXPECT_EQ(monitor.Init(), 0);

    std::vector<monitoring::RawAuthEvent> events;
    monitor.PollOnce(events, 1000);
    fixture.Join();

    EXPECT_EQ(events.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(events[0].event_type, monitoring::EventType::AuthLogin);
    EXPECT_EQ(events[0].user, "erin");
    return true;
}

}  // namespace

int main() {
    const std::vector<std::pair<std::string, std::function<bool()>>> tests = {
        {"USER_AUTH failed -> AuthLoginError", TestUserAuthFailed},
        {"USER_LOGIN success -> AuthLogin", TestUserLoginSuccess},
        {"USER_LOGOUT -> AuthLogout", TestUserLogout},
        {"USER_AUTH sudo success -> AuthPrivEscalation", TestPrivilegeFromUserAuthSudo},
        {"CRED_ACQ su success -> AuthPrivEscalation", TestPrivilegeFromCredAcqSu},
        {"USER_START session_open -> AuthLogin", TestSessionStartLogin},
        {"USER_CMD sudo command -> AuthPrivEscalation", TestUserCmdSudoCommand},
        {"Ignore non matching audit event", TestIgnoreNonMatching},
        {"Source builds AuthEvent from RawAuthEvent", TestSourceBuildAuthEventFromRawEvent},
        {"Read audit line from unix socket", TestSocketRead},
        {"Read audit line without trailing newline", TestSocketReadWithoutTrailingNewline},
    };

    int failed = 0;
    for (const auto& [name, test] : tests) {
        if (test()) {
            std::cout << "[ OK ] " << name << '\n';
        } else {
            std::cerr << "[FAIL] " << name << '\n';
            ++failed;
        }
    }

    if (failed != 0) {
        std::cerr << failed << " test(s) failed\n";
        return 1;
    }

    std::cout << "All tests passed\n";
    return 0;
}
