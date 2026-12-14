#define _GNU_SOURCE
#include "ianus_executor_entry_vnext.h"

#ifdef __linux__
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { START_MS = 3000, RECOVERY_MS = 60000, CLIENT_MS = 1000, POLL_MS = 20, REAP_MS = 1000 };

static uint64_t clock_ms(void)
{
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0) return 0;
    return (uint64_t)time.tv_sec * 1000u + (uint64_t)time.tv_nsec / 1000000u;
}

static bool before(uint64_t deadline)
{
    const uint64_t now = clock_ms();
    return now && now < deadline;
}

static bool peer(int fd, uid_t uid, pid_t pid)
{
    struct ucred credentials;
    socklen_t size = sizeof(credentials);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
        size == sizeof(credentials) && credentials.uid == uid &&
        credentials.pid > 0 && (!pid || credentials.pid == pid);
}

static bool is_listener(int fd)
{
    struct sockaddr_storage address;
    socklen_t size = sizeof(address);
    int type = 0, listening = 0;
    socklen_t type_size = sizeof(type), listening_size = sizeof(listening);
    const int descriptor = fcntl(fd, F_GETFD), flags = fcntl(fd, F_GETFL);
    return descriptor >= 0 && (descriptor & FD_CLOEXEC) && flags >= 0 && (flags & O_NONBLOCK) &&
        getsockname(fd, (struct sockaddr *)&address, &size) == 0 && address.ss_family == AF_UNIX &&
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_size) == 0 && type == SOCK_STREAM &&
        getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &listening_size) == 0 && listening;
}

static bool check_attachment(const struct ianus_executor_entry_application *application,
    uint64_t deadline, struct ianus_executor_entry_proof *proof)
{
    return before(deadline) && application && application->attach &&
        application->attach(application->context, deadline, proof) && proof->generation.value &&
        before(deadline);
}

static bool exchange(int fd, void *buffer, size_t size, uint64_t deadline, bool write)
{
    char *cursor = buffer;
    while (size && before(deadline)) {
        const ssize_t count = write ? send(fd, cursor, size, MSG_DONTWAIT | MSG_NOSIGNAL) :
            recv(fd, cursor, size, MSG_DONTWAIT);
        if (count > 0) {
            cursor += count;
            size -= (size_t)count;
        } else {
            if (!count || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) return false;
            const uint64_t now = clock_ms();
            if (!now || now >= deadline) return false;
            const uint64_t remaining = deadline - now;
            struct pollfd descriptor = { .fd = fd, .events = write ? POLLOUT : POLLIN };
            (void)poll(&descriptor, 1, remaining < POLL_MS ? (int)remaining : POLL_MS);
        }
    }
    return size == 0u;
}

static void status_client(int fd, uint64_t deadline, void *context,
    bool (*status)(void *, uint64_t, char *, size_t, size_t *))
{
    static const char request[] = "I3 STATUS 0\n";
    char header[sizeof(request) - 1u];
    if (!before(deadline) || !peer(fd, geteuid(), 0) ||
        !exchange(fd, header, sizeof(header), deadline, false)) return;
    if (memcmp(header, request, sizeof(header))) {
        char refused[] = "400\n{\"outcome\":\"refused\"}\n";
        (void)exchange(fd, refused, sizeof(refused) - 1u, deadline, true);
        return;
    }
    char *payload = malloc(IANUS_EXECUTOR_ENTRY_STATUS_LIMIT);
    size_t size = 0;
    if (payload && before(deadline) &&
        status(context, deadline, payload, IANUS_EXECUTOR_ENTRY_STATUS_LIMIT, &size) &&
        size && size <= IANUS_EXECUTOR_ENTRY_STATUS_LIMIT) {
        char prefix[] = "200\n", newline = '\n';
        if (exchange(fd, prefix, sizeof(prefix) - 1u, deadline, true) &&
            exchange(fd, payload, size, deadline, true))
            (void)exchange(fd, &newline, 1u, deadline, true);
    }
    free(payload);
}

struct manager_output {
    struct ianus_executor_ipc_message_vnext message;
    uint64_t deadline;
    bool pending;
};

static bool manager_send(struct ianus_executor_ipc_vnext *session,
    const struct ianus_executor_entry_application *application, struct manager_output *output)
{
    const struct ianus_executor_entry_manager_control *control = application->control;
    if (!control || !control->next_output) return true;
    if (!output->pending) {
        output->message = (struct ianus_executor_ipc_message_vnext){ .client = -1 };
        output->deadline = 0;
        output->pending = control->next_output(application->context, &output->message, &output->deadline);
        if (!output->pending) return true;
    }
    const bool status_query = output->message.kind == IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY;
    const bool allowed = status_query || output->message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE ||
        output->message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED;
    const enum ianus_executor_ipc_result_vnext sent = allowed ?
        ianus_executor_ipc_vnext_send(session, &output->message, output->deadline) : IANUS_EXECUTOR_IPC_REFUSED;
    if (sent == IANUS_EXECUTOR_IPC_AGAIN) return true;
    output->pending = false;
    if (status_query) {
        (void)close(output->message.client);
        return sent == IANUS_EXECUTOR_IPC_OK || sent == IANUS_EXECUTOR_IPC_EXPIRED;
    }
    control->outcome(application->context, sent, sent == IANUS_EXECUTOR_IPC_OK ? session->sent : 0);
    return sent == IANUS_EXECUTOR_IPC_OK;
}

static void manager_admit(const struct ianus_executor_entry_application *application, int client)
{
    const struct ianus_executor_entry_manager_control *control = application->control;
    if (peer(client, geteuid(), 0)) {
        if (control && control->admit_client) {
            if (control->admit_client(application->context, client)) return;
        } else {
            status_client(client, clock_ms() + CLIENT_MS, application->context, application->status);
        }
    }
    (void)close(client);
}

int ianus_executor_entry_manager(const char *launch_argument,
    const struct ianus_executor_entry_application *application)
{
    const int channel = IANUS_CONTROLLER_CHILD_CHANNEL_FD;
    const pid_t parent = getppid();
    ianus_respawn_permit_v1 launch;
    struct ianus_executor_ipc_vnext session;
    const struct ianus_executor_entry_manager_control *control = application ? application->control : NULL;
    if (parent <= 1 || !application || (!application->status && !(control && control->admit_client)) ||
        (control && control->next_output && (!control->outcome || !control->on_input || !control->closed)) ||
        !ianus_controller_child_vnext_parse_identity_argument(launch_argument, &launch) ||
        !peer(channel, geteuid(), parent) || !ianus_executor_ipc_vnext_init(&session, channel,
            IANUS_EXECUTOR_IPC_MANAGER, &launch) || getppid() != parent) return 1;

    const uint64_t start = clock_ms(), deadline = start + (launch.attempt || control ? RECOVERY_MS : START_MS);
    struct ianus_executor_entry_proof proof = {0};
    struct manager_output output = {0};
    int result = 1;
    if (!start || !check_attachment(application, deadline, &proof) || getppid() != parent) goto finish;
    struct ianus_executor_ipc_message_vnext attached = {
        .kind = IANUS_EXECUTOR_IPC_MANAGER_ATTACHED, .client = -1,
        .generation = proof.generation, .stamp = { clock_ms() },
    };
    memcpy(attached.registry_sha256, proof.registry_sha256, sizeof(attached.registry_sha256));
    if (ianus_executor_ipc_vnext_send(&session, &attached, deadline) != IANUS_EXECUTOR_IPC_OK) goto finish;

    bool ready = false;
    uint64_t pending_status = 0;
    uint64_t requested_at = 0;
    for (;;) {
        const uint64_t now = clock_ms();
        if (!now || getppid() != parent || (!ready && now >= deadline) ||
            (ready && control && control->alive && !control->alive(application->context)) ||
            (ready && !manager_send(&session, application, &output))) break;
        struct pollfd waiter = { .fd = channel, .events = POLLIN | (output.pending ? POLLOUT : 0) };
        const int polled = poll(&waiter, 1, POLL_MS);
        if (polled < 0 && errno != EINTR) break;
        if (polled <= 0 || !(waiter.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) continue;
        struct ianus_executor_ipc_message_vnext message;
        const enum ianus_executor_ipc_result_vnext received =
            ianus_executor_ipc_vnext_receive(&session, &message, ready ? now + POLL_MS * 2u : deadline);
        if (received == IANUS_EXECUTOR_IPC_AGAIN || received == IANUS_EXECUTOR_IPC_EXPIRED) continue;
        if (received == IANUS_EXECUTOR_IPC_CLOSED) result = 0;
        if (received != IANUS_EXECUTOR_IPC_OK) break;
        if (!ready && message.kind == IANUS_EXECUTOR_IPC_NATIVE_ATTACHED &&
            message.generation.value == proof.generation.value &&
            message.stamp.value >= attached.stamp.value && message.stamp.value <= clock_ms()) {
            if (pending_status ||
                (control && control->native_attached &&
                    !control->native_attached(application->context, message.operation.value)) ||
                !before(deadline)) break;
            if (!launch.attempt) {
                ready = true;
                continue;
            }
            const struct ianus_executor_ipc_message_vnext safe = {
                .kind = IANUS_EXECUTOR_IPC_MANAGER_ACK, .client = -1,
                .ack_kind = IANUS_CONTROLLER_ACK_SAFE_READY, .stamp = { clock_ms() },
            };
            const struct ianus_executor_ipc_message_vnext query = {
                .kind = IANUS_EXECUTOR_IPC_STATUS, .client = -1,
            };
            requested_at = safe.stamp.value;
            if (ianus_executor_ipc_vnext_send(&session, &safe, deadline) != IANUS_EXECUTOR_IPC_OK ||
                ianus_executor_ipc_vnext_send(&session, &query, deadline) != IANUS_EXECUTOR_IPC_OK) break;
            pending_status = session.sent;
        } else if (!ready && pending_status && message.kind == IANUS_EXECUTOR_IPC_STATUS_RESULT &&
                   message.response_to == pending_status && message.stamp.value >= requested_at &&
                   message.stamp.value <= clock_ms() &&
                   message.disposition != IANUS_RECOVERY_DISPOSITION_NONE &&
                   (!message.generation.value || message.generation.value == proof.generation.value)) {
            const struct ianus_executor_ipc_message_vnext complete = {
                .kind = IANUS_EXECUTOR_IPC_MANAGER_ACK, .client = -1,
                .ack_kind = IANUS_CONTROLLER_ACK_RECOVERY_COMPLETE, .stamp = { clock_ms() },
                .disposition = message.disposition, .generation = message.generation, .operation = message.operation,
            };
            if (ianus_executor_ipc_vnext_send(&session, &complete, deadline) != IANUS_EXECUTOR_IPC_OK) break;
            ready = true; /* Executor independently gates actual descriptor handoff. */
        } else if (message.kind == IANUS_EXECUTOR_IPC_TAKE_CLIENT) {
            if (!ready || getppid() != parent) {
                (void)close(message.client);
                break;
            }
            manager_admit(application, message.client);
        } else if (ready && control && control->on_input &&
            (message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_GRANT ||
             message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_RESOLVED ||
             message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_BUSY ||
             message.kind == IANUS_EXECUTOR_IPC_NATIVE_APPLICATION)) {
            if (!control->on_input(application->context, &message)) break;
        } else {
            break;
        }
    }
finish:
    (void)close(channel);
    if (output.pending) {
        if (output.message.kind == IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY) (void)close(output.message.client);
        else control->outcome(application->context, IANUS_EXECUTOR_IPC_CLOSED, 0);
    }
    if (control && control->closed) control->closed(application->context);
    return result;
}

static enum ianus_executor_supervisor_event_kind_vnext observe(
    struct ianus_executor_supervisor_vnext *driver, const struct ianus_executor_entry_config *config,
    struct ianus_executor_supervisor_event_vnext *event)
{
    const enum ianus_executor_supervisor_event_kind_vnext kind =
        ianus_executor_supervisor_vnext_observe(driver, (ianus_monotonic_stamp){ clock_ms() }, event);
    if (kind != IANUS_EXECUTOR_SUPERVISOR_NO_EVENT && config->observe)
        config->observe(config->application.context, event);
    return kind;
}

static bool finish_owner(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_entry_config *config)
{
    if (ianus_executor_supervisor_vnext_destroy(driver)) return true;
    struct ianus_executor_supervisor_projection_vnext projection;
    const ianus_openwrt_supervisor_result_v1 projected = ianus_executor_supervisor_vnext_project(driver, &projection);
    if (projected != IANUS_OPENWRT_SUPERVISOR_OK && projected != IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE)
        return false;
    if (projection.child_pid > 0)
        (void)ianus_executor_supervisor_vnext_signal(driver, &projection.launch, SIGKILL);
    const uint64_t deadline = clock_ms() + REAP_MS;
    while (before(deadline)) {
        struct ianus_executor_supervisor_event_vnext event;
        (void)observe(driver, config, &event);
        if (ianus_executor_supervisor_vnext_destroy(driver)) return true;
        (void)poll(NULL, 0, POLL_MS);
    }
    return false;
}

static bool admit_manager(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_entry_config *config, const struct ianus_executor_entry_proof *proof,
    const struct ianus_executor_ipc_message_vnext *message, uint64_t start, uint64_t deadline)
{
    if (message->kind != IANUS_EXECUTOR_IPC_MANAGER_ATTACHED ||
        message->stamp.value < start || !before(deadline) ||
        message->stamp.value > clock_ms() || message->generation.value != proof->generation.value ||
        memcmp(message->registry_sha256, proof->registry_sha256, sizeof(proof->registry_sha256))) return false;
    if (config->recovery &&
        (!config->recovery->reattach(config->application.context, &driver->ipc.identity, proof, deadline) ||
         !before(deadline))) return false;
    uint64_t intent_revision = 0u;
    if (config->native_intent &&
        (!config->native_intent(config->application.context, &driver->ipc.identity, deadline, &intent_revision) ||
         !before(deadline))) return false;
    const struct ianus_executor_ipc_message_vnext response = {
        .kind = IANUS_EXECUTOR_IPC_NATIVE_ATTACHED, .client = -1,
        .stamp = { clock_ms() }, .generation = proof->generation, .operation = { intent_revision },
    };
    return ianus_executor_supervisor_vnext_attach(driver, &driver->ipc.identity, true) &&
        ianus_executor_supervisor_vnext_send(driver, &response, deadline) == IANUS_EXECUTOR_IPC_OK;
}

static void dispatch(struct ianus_executor_supervisor_vnext *driver, int listener, uid_t uid)
{
    const int client = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client < 0) return;
    const uint64_t now = clock_ms();
    if (now && peer(client, uid, 0)) {
        const struct ianus_executor_ipc_message_vnext message = {
            .kind = IANUS_EXECUTOR_IPC_TAKE_CLIENT, .client = client,
        };
        (void)ianus_executor_supervisor_vnext_send(driver, &message, now + CLIENT_MS);
    }
    (void)close(client);
}

enum owner_phase {
    OWNER_ATTACHING,
    OWNER_SAFE_READY,
    OWNER_STATUS_QUERY,
    OWNER_RECOVERY_COMPLETE,
    OWNER_SERVING,
    OWNER_REAPING,
    OWNER_TERMINAL,
};

struct owner_connection {
    enum owner_phase phase;
    uint64_t start;
    uint64_t deadline;
    uint64_t recovery_status_stamp;
};

static bool same_launch(const ianus_respawn_permit_v1 *a, const ianus_respawn_permit_v1 *b)
{
    return a->contract_version == b->contract_version && a->boot_id == b->boot_id &&
        a->incident_id == b->incident_id && a->attempt == b->attempt &&
        a->runtime_id == b->runtime_id && a->permit_id == b->permit_id;
}

static bool handle_recovery_message(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_entry_config *config, struct owner_connection *connection,
    const struct ianus_executor_ipc_message_vnext *message)
{
    const bool query = connection->phase == OWNER_STATUS_QUERY;
    const bool safe = connection->phase == OWNER_SAFE_READY;
    const ianus_controller_ack_kind_v1 kind = safe ? IANUS_CONTROLLER_ACK_SAFE_READY :
        IANUS_CONTROLLER_ACK_RECOVERY_COMPLETE;
    if (query ? message->kind != IANUS_EXECUTOR_IPC_STATUS :
        (message->kind != IANUS_EXECUTOR_IPC_MANAGER_ACK || message->ack_kind != kind ||
         message->stamp.value > clock_ms() || message->stamp.value < connection->recovery_status_stamp))
        return false;

    struct ianus_executor_supervisor_proof_vnext proof = {0};
    const uint64_t started = clock_ms();
    if (!started || !config->recovery->verify(config->application.context, &driver->ipc.identity, kind,
            connection->deadline, &proof) || !before(connection->deadline) ||
        !same_launch(&proof.launch, &driver->ipc.identity) || proof.verified_at.value < started ||
        proof.verified_at.value > clock_ms()) return false;
    if (!query) {
        if (!ianus_executor_supervisor_vnext_acknowledge(driver, &proof)) return false;
        connection->phase = safe ? OWNER_STATUS_QUERY : OWNER_SERVING;
        return true;
    }

    if (!proof.cleanup_confirmed || !proof.direct_baseline_confirmed ||
        proof.verified_at.value < driver->spawn_stamp.value ||
        proof.disposition == IANUS_RECOVERY_DISPOSITION_NONE) return false;
    const struct ianus_executor_ipc_message_vnext response = {
        .kind = IANUS_EXECUTOR_IPC_STATUS_RESULT, .client = -1, .response_to = message->ordinal,
        .stamp = proof.verified_at, .disposition = proof.disposition,
        .generation = proof.generation, .operation = proof.operation,
    };
    if (ianus_executor_supervisor_vnext_send(driver, &response, connection->deadline) != IANUS_EXECUTOR_IPC_OK)
        return false;
    connection->recovery_status_stamp = response.stamp.value;
    connection->phase = OWNER_RECOVERY_COMPLETE;
    return true;
}

static bool handle_manager(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_entry_config *config, struct ianus_executor_entry_proof *registry,
    struct owner_connection *connection)
{
    struct ianus_executor_ipc_message_vnext message;
    const uint64_t now = clock_ms();
    const bool serving = connection->phase == OWNER_SERVING;
    if (!now || (serving && !config->on_control)) return false;
    const uint64_t deadline = serving ? now + CLIENT_MS : connection->deadline;
    const enum ianus_executor_ipc_result_vnext received =
        ianus_executor_supervisor_vnext_receive(driver, &message, deadline);
    if (received == IANUS_EXECUTOR_IPC_AGAIN) return true;
    if (received != IANUS_EXECUTOR_IPC_OK) return false;
    if (message.kind == IANUS_EXECUTOR_IPC_NATIVE_STATUS_QUERY) {
        if (serving && config->on_control(config->application.context, driver, &message, deadline)) return true;
        (void)close(message.client);
        return false;
    }
    if (serving)
        return (message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_PREPARE ||
                message.kind == IANUS_EXECUTOR_IPC_PUBLICATION_OBSERVED) &&
            config->on_control(config->application.context, driver, &message, deadline);
    if (connection->phase != OWNER_ATTACHING)
        return config->recovery && handle_recovery_message(driver, config, connection, &message);

    if (config->recovery &&
        !check_attachment(&config->application, connection->deadline, registry)) return false;
    if (!admit_manager(driver, config, registry, &message, connection->start, connection->deadline))
        return false;
    connection->phase = driver->ipc.identity.attempt ? OWNER_SAFE_READY : OWNER_SERVING;
    return true;
}

static void after_stop(struct ianus_executor_supervisor_vnext *driver,
    const struct ianus_executor_entry_config *config, const struct ianus_executor_supervisor_event_vnext *event,
    struct owner_connection *connection)
{
    const uint64_t now = clock_ms(), deadline = now + RECOVERY_MS;
    ianus_crash_safety_ticket_v1 ticket = {0};
    const bool locked_out = connection->phase == OWNER_TERMINAL || event->terminal;
    connection->phase = OWNER_TERMINAL;
    /* Even when the third death exhausted launching, the owner must fence
     * and settle its old epoch before projecting terminal STATUS. */
    const bool settled = now && config->recovery->ticket(config->application.context, event, deadline, &ticket);
    if (!settled || locked_out || !before(deadline) ||
        ticket.direct_safe_confirmation_stamp.value > clock_ms()) return;
    connection->start = clock_ms();
    connection->deadline = connection->start + RECOVERY_MS;
    connection->recovery_status_stamp = 0;
    if (ianus_executor_supervisor_vnext_restart(driver, &ticket) == IANUS_OPENWRT_SUPERVISOR_OK)
        connection->phase = OWNER_ATTACHING;
}

static bool request_reap(struct ianus_executor_supervisor_vnext *driver, struct owner_connection *connection)
{
    struct ianus_executor_supervisor_projection_vnext projection;
    const ianus_openwrt_supervisor_result_v1 projected = ianus_executor_supervisor_vnext_project(driver, &projection);
    if ((projected != IANUS_OPENWRT_SUPERVISOR_OK && projected != IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE) ||
        projection.child_pid <= 0) return false;
    /* A concurrent exit can race the signal. The exact observation, never
     * the signal result or a channel EOF, decides whether we may relaunch. */
    (void)ianus_executor_supervisor_vnext_signal(driver, &projection.launch, SIGKILL);
    connection->phase = OWNER_REAPING;
    connection->deadline = clock_ms() + REAP_MS;
    return true;
}

static void serve_executor_status(const struct ianus_executor_entry_config *config)
{
    const int client = accept4(config->listener_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client < 0) return;
    const uint64_t now = clock_ms();
    if (now) status_client(client, now + CLIENT_MS, config->application.context, config->recovery->terminal_status);
    (void)close(client);
}

int ianus_executor_entry_run(const struct ianus_executor_entry_config *config)
{
    if (!config || config->client_uid != geteuid() || !is_listener(config->listener_fd) ||
        (config->recovery && (!config->recovery->ticket || !config->recovery->reattach ||
         !config->recovery->verify || !config->recovery->terminal_status))) return 1;
    struct owner_connection connection = { .phase = OWNER_ATTACHING, .start = clock_ms() };
    connection.deadline = connection.start + (config->on_control ? RECOVERY_MS : START_MS);
    struct ianus_executor_entry_proof proof = {0};
    if (!connection.start || !check_attachment(&config->application, connection.deadline, &proof)) return 1;

    struct ianus_executor_supervisor_vnext driver = {0};
    const ianus_openwrt_supervisor_result_v1 initialized =
        ianus_executor_supervisor_vnext_init(&driver, &config->supervisor);
    int result = 1;
    if (initialized == IANUS_OPENWRT_SUPERVISOR_TERMINAL_READ_SERVICE && config->recovery)
        connection.phase = OWNER_TERMINAL;
    else if (initialized != IANUS_OPENWRT_SUPERVISOR_OK ||
             !ianus_executor_supervisor_vnext_start_initial(&driver, true)) goto finish;

    for (;;) {
        if (config->stopping && config->stopping(config->application.context)) {
            result = 0;
            break;
        }
        struct ianus_executor_supervisor_event_vnext event;
        const enum ianus_executor_supervisor_event_kind_vnext kind = observe(&driver, config, &event);
        if (kind == IANUS_EXECUTOR_SUPERVISOR_STOPPED || kind == IANUS_EXECUTOR_SUPERVISOR_LAUNCH_FAILED) {
            if (!config->recovery) break;
            after_stop(&driver, config, &event, &connection);
            continue;
        }
        if (kind == IANUS_EXECUTOR_SUPERVISOR_CUSTODY_LOST) {
            if (!config->recovery) break;
            connection.phase = OWNER_TERMINAL;
        }
        if (connection.phase == OWNER_REAPING && !before(connection.deadline))
            connection.phase = OWNER_TERMINAL;

        const bool terminal = connection.phase == OWNER_TERMINAL;
        const bool reaping = connection.phase == OWNER_REAPING;
        const bool serving = connection.phase == OWNER_SERVING;
        const int channel = terminal || reaping ? -1 : ianus_executor_supervisor_vnext_channel(&driver);
        bool failed = kind == IANUS_EXECUTOR_SUPERVISOR_CHANNEL_FAILED ||
            (!terminal && !reaping && (!serving ? !before(connection.deadline) : channel < 0));
        if (!failed && serving && config->flush)
            failed = !config->flush(config->application.context, &driver, clock_ms() + POLL_MS);
        struct pollfd descriptors[] = {
            { .fd = channel, .events = POLLIN },
            { .fd = serving || terminal ? config->listener_fd : -1, .events = POLLIN },
        };
        const int polled = failed ? 0 : poll(descriptors, 2, POLL_MS);
        if (polled < 0 && errno != EINTR) break;
        if (polled > 0) {
            if (descriptors[1].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
            failed = (descriptors[0].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
                ((descriptors[0].revents & POLLIN) && !handle_manager(&driver, config, &proof, &connection));
            if (!failed && descriptors[1].revents & POLLIN) {
                if (terminal || (config->recovery && !config->on_control)) serve_executor_status(config);
                else dispatch(&driver, config->listener_fd, config->client_uid);
            }
        }
        if (failed && (!config->recovery || !request_reap(&driver, &connection))) break;
    }
finish:
    return finish_owner(&driver, config) ? result : 1;
}

#else

int ianus_executor_entry_manager(const char *launch_argument,
    const struct ianus_executor_entry_application *application)
{
    (void)launch_argument;
    (void)application;
    return 1;
}

int ianus_executor_entry_run(const struct ianus_executor_entry_config *config)
{
    (void)config;
    return 1;
}

#endif
