#include <fcntl.h>
#include <poll.h>
#include <sys/fanotify.h>
#include <unistd.h>
#include <iostream>
#include <cstring>

int main() {
    // Инициализация с минимальными флагами
    int fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC, O_RDONLY);
    if (fd < 0) {
        std::cerr << "fanotify_init failed: " << strerror(errno) << std::endl;
        return 1;
    }
    std::cout << "fanotify_init OK, fd=" << fd << "\n";

    // Пробуем маркировать /etc/passwd
    int ret = fanotify_mark(fd, FAN_MARK_ADD, FAN_CLOSE_WRITE, AT_FDCWD, "/etc/passwd");
    if (ret < 0) {
        std::cerr << "fanotify_mark failed: " << strerror(errno) << std::endl;
        close(fd);
        return 1;
    }
    std::cout << "fanotify_mark OK\n";

    // Ждём событие 30 секунд
    std::cout << "Waiting for events on /etc/passwd (30 sec)...\n";
    std::cout << "In another terminal: sudo echo 'test' >> /etc/passwd\n\n";
    
    pollfd pfd = {.fd = fd, .events = POLLIN};
    if (poll(&pfd, 1, 30000) > 0) {
        char buf[8192];
        ssize_t len = read(fd, buf, sizeof(buf));
        std::cout << "✓ EVENT received! bytes=" << len << "\n";
        
        auto* meta = reinterpret_cast<fanotify_event_metadata*>(buf);
        std::cout << "  mask=0x" << std::hex << meta->mask << std::dec
                  << " pid=" << meta->pid << " fd=" << meta->fd << "\n";
        if (meta->fd >= 0) close(meta->fd);
    } else {
        std::cout << "✗ No events received (timeout)\n";
    }

    close(fd);
    return 0;
}