# AuthEventSource

Самостоятельный пример источника мониторинга аутентификации.

Источник читает строковые auditd/audisp события из Unix-сокета audisp-плагина, выбирает события аутентификации и повышения привилегий, преобразует их в `monitoring::AuthEvent` и отправляет в `IEventQueue`.

## События мониторинга

| Audit событие | Условие | EventType | Имя `GetEventName()` |
|---|---|---|---|
| `USER_AUTH` | `res=failed` | `AuthLoginError` | `userAuthError` |
| `USER_LOGIN` | `res=success` | `AuthLogin` | `userLogin` |
| `USER_LOGOUT` | любое | `AuthLogout` | `userLogout` |
| `USER_AUTH` | `exe=su/sudo`, `res=success` | `AuthPrivEscalation` | `privilegeEscalation` |
| `USER_START` | `op=session_open`, `res=success` | `AuthLogin` или `AuthPrivEscalation` для `su/sudo` | `userLogin` / `privilegeEscalation` |
| `USER_END` | session close | `AuthLogout` | `userLogout` |
| `CRED_ACQ`, `CRED_REFR` | `exe=su/sudo`, `res=success` | `AuthPrivEscalation` | `privilegeEscalation` |
| `USER_CMD` | команда sudo | `AuthPrivEscalation` | `privilegeEscalation` |
| `ANOM_ROOT_TRANS` | любое | `AuthPrivEscalation` | `privilegeEscalation` |

Наружу по-прежнему выходят только четыре объявленных auth-события мониторинга.
Дополнительные audit-типы используются как более надежные источники фактов.


## Поля `AuthEvent`

Специфичная часть auth-события intentionally минимальная:

```cpp
struct AuthEvent : MonitorEvent {
    std::string path;        // исполняемый файл: exe/comm
    std::string user;        // учетная запись/пользователь: acct/user/id/auid/uid
    std::string audit_type;  // исходный audit type: USER_AUTH, USER_LOGIN, ...
    std::string terminal;    // terminal из audit-события
    std::string hostname;    // hostname/host из audit-события
};
```

Обязательные общие поля события остаются в `MonitorEvent`: `pid`, `ppid`, `timestamp`, `src_type`, `type`, `result`. Диагностические поля вроде `audit_serial`, `raw`, `command`, `address`, `action`, `exe` наружу больше не отдаются. Для исполняемого файла используется `path`.

## Сборка

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Запуск примера

```bash
./build/auth_monitor_example --socket /var/run/audispd_events
```

Примерный `main` печатает события сразу после получения: stdout/stderr включены в `unitbuf`, а каждая строка события дополнительно завершается `std::flush`. Это важно при запуске через IDE, `systemd`, pipe или `tee`, где stdout иначе может буферизоваться до остановки процесса.

Путь к сокету можно передать через `AuthSourceConfig`:

```cpp
monitoring::AuthSourceConfig config;
config.socket_path = "/var/run/audispd_events";
monitoring::AuthEventSource source(queue, config);
```

или через `SetConfig()` до `Start()`:

```cpp
monitoring::AuthEventSource source(queue);
source.SetConfig(config);
```

## Пример настройки audisp af_unix

Проверьте конфигурацию вашего дистрибутива. Обычно нужен включенный `af_unix` plugin с `format = string`, например:

```ini
active = yes
direction = out
path = builtin_af_unix
type = builtin
args = 0640 /var/run/audispd_events
format = string
```

После изменения конфигурации перезапустите auditd/auditd dispatcher и запустите пример от пользователя, которому разрешено читать этот сокет.

Для быстрой проверки можно выполнить в другом терминале:

```bash
sudo -i
exit
ssh localhost
```

или отправить тестовую audit-строку в собственный Unix-сокет и указать его через `--socket`.
