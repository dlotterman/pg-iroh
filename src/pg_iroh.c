/* PostgreSQL supervisor. Lab fault hooks require PG_IROH_LAB. */
#include "postgres.h"
#include "fmgr.h"
#include "funcapi.h"
#include "access/htup_details.h"
#include "catalog/pg_type_d.h"
#include "utils/array.h"
#include "utils/timestamp.h"
#include <math.h>
#include "libpq/pqsignal.h"
#include "miscadmin.h"
#include "postmaster/bgworker.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/shmem.h"
#include "storage/spin.h"
#include "storage/lwlock.h"
#include "utils/guc.h"
#include "utils/builtins.h"
#include "utils/wait_event.h"
#include <signal.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <time.h>
#include "parent_death.h"
#if defined(__linux__)
#include <sys/xattr.h>
#endif
#include <sys/wait.h>
#include <unistd.h>

#ifdef PG_IROH_LAB
#define MODULE_NAME "pg_iroh_probe"
#define GUC_ENABLED "pg_iroh_probe.supervise"
#define GUC_POLICY "pg_iroh_probe.allowed_peer"
#define GUC_PREFIX "pg_iroh_probe."
#define pg_iroh_main pg_iroh_probe_main
#else
#define MODULE_NAME "pg_iroh"
#define GUC_ENABLED "pg_iroh.enabled"
#define GUC_POLICY "pg_iroh.peer_policy_file"
#define GUC_PREFIX "pg_iroh."
PG_FUNCTION_INFO_V1(pg_iroh_version);
Datum pg_iroh_version(PG_FUNCTION_ARGS)
{
    PG_RETURN_TEXT_P(cstring_to_text("0.1.3"));
}
#endif
PG_MODULE_MAGIC;
PGDLLEXPORT void _PG_init(void);
PGDLLEXPORT void pg_iroh_main(Datum arg);
static bool supervise = false;
static char *helper_path = NULL;
static char *key_file = NULL;
static char *allowed_peer = NULL;
static char *backend_source = NULL;
static volatile sig_atomic_t restart_requested = false;
static volatile sig_atomic_t reload_requested = false;
static char *udp_address = NULL;
static char *backend_address = NULL;
static char *relay_urls = NULL;
static int max_connections = 64;
static int max_pending_handshakes = 16;
static int max_connections_per_peer = 8;
static int max_streams = 64;
static int max_streams_per_peer = 8;
static int setup_timeout_ms = 10000;
static int idle_timeout_ms = 10000;
static int stream_receive_window = 262144;
static int receive_window = 262144;
static int send_window = 262144;
static int drain_timeout_ms = 10000;
static int relay_timeout_ms = 20000;
static int keepalive_interval_ms = 1000;

#ifndef PG_IROH_LAB
typedef struct HelperStatsSample
{
    uint64 sequence;
    uint64 sample_ms;
    uint64 open;
    uint64 relay_required;
    uint64 relay_known;
    uint64 homes;
    uint64 connected;
    uint64 errors;
    uint64 auth_denied;
    uint64 accepted;
    uint64 rejected[4];
    uint64 bytes_backend;
    uint64 bytes_peer;
    uint64 buckets[10];
    uint64 count;
    uint64 sum_bits;
} HelperStatsSample;

/* PGIS0001 carries 28 u64 words after its 8-byte header: 232 bytes in all. */
StaticAssertDecl(sizeof(HelperStatsSample) == 28 * sizeof(uint64),
                 "HelperStatsSample must hold exactly the 28 PGIS0001 words");

/* Only the supervisor writes; SQL observes its current-generation startup signal. */
typedef struct ReadinessSnapshot
{
    slock_t mutex;
    bool ready;
    bool sampled;
    HelperStatsSample sample;
    int64 generation;
    TimestampTz observed;
} ReadinessSnapshot;
static ReadinessSnapshot *readiness = NULL;
static shmem_request_hook_type previous_request_hook = NULL;
static shmem_startup_hook_type previous_startup_hook = NULL;

static void
publish_readiness(bool ready)
{
    if (readiness == NULL)
        return;
    SpinLockAcquire(&readiness->mutex);
    readiness->ready = ready;
    if (!ready) readiness->sampled = false;
    SpinLockRelease(&readiness->mutex);
}

static void
readiness_request(void)
{
    if (previous_request_hook)
        previous_request_hook();
    RequestAddinShmemSpace(sizeof(ReadinessSnapshot));
}

static void
readiness_startup(void)
{
    bool found;
    if (previous_startup_hook)
        previous_startup_hook();
    LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
    readiness = ShmemInitStruct("pg_iroh readiness", sizeof(ReadinessSnapshot), &found);
    if (!found)
    {
        SpinLockInit(&readiness->mutex);
        readiness->ready = false;
        readiness->sampled = false;
    }
    LWLockRelease(AddinShmemInitLock);
}

PG_FUNCTION_INFO_V1(pg_iroh_ready);
Datum
pg_iroh_ready(PG_FUNCTION_ARGS)
{
    bool ready = false;
    if (readiness != NULL)
    {
        SpinLockAcquire(&readiness->mutex);
        ready = readiness->ready;
        SpinLockRelease(&readiness->mutex);
    }
    PG_RETURN_BOOL(ready);
}

static uint64
monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static Datum
unsigned_numeric(uint64 value)
{
    char buffer[32];
    snprintf(buffer, sizeof(buffer), "%llu", (unsigned long long) value);
    return DirectFunctionCall3(numeric_in, CStringGetDatum(buffer), ObjectIdGetDatum(InvalidOid), Int32GetDatum(-1));
}

PG_FUNCTION_INFO_V1(pg_iroh_stats);
Datum
pg_iroh_stats(PG_FUNCTION_ARGS)
{
    ReadinessSnapshot copy = {0};
    TupleDesc desc;
    Datum values[19] = {0};
    bool nulls[19] = {false};
    Datum rejects[4], buckets[10], bounds[10];
    static const double limits[10] = {.001,.005,.01,.025,.05,.1,.25,1,10,120};
    uint64 now;
    double sum;
    int i;
    if (get_call_result_type(fcinfo, NULL, &desc) != TYPEFUNC_COMPOSITE)
        elog(ERROR, "pg_iroh_stats requires a composite result");
    if (readiness != NULL)
    {
        SpinLockAcquire(&readiness->mutex);
        memcpy(&copy, readiness, sizeof(copy));
        SpinLockRelease(&readiness->mutex);
    }
    /* Read after copying: publication may be newer than an earlier clock read. */
    now = monotonic_ms();
    values[2] = BoolGetDatum(copy.sampled && now >= copy.sample.sample_ms && now - copy.sample.sample_ms <= 3000);
    values[3] = BoolGetDatum(copy.sampled && !DatumGetBool(values[2]));
    if (!copy.sampled)
    {
        for (i = 0; i < 19; i++) if (i != 2 && i != 3) nulls[i] = true;
    }
    else
    {
        values[0] = Int64GetDatum(copy.generation);
        values[1] = TimestampTzGetDatum(copy.observed);
        values[4] = BoolGetDatum(copy.sample.open);
        values[5] = BoolGetDatum(copy.sample.relay_required);
        values[6] = BoolGetDatum(copy.sample.relay_known);
        values[7] = Int64GetDatum(copy.sample.homes);
        values[8] = Int64GetDatum(copy.sample.connected);
        values[9] = Int64GetDatum(copy.sample.errors);
        values[10] = Int64GetDatum(copy.sample.auth_denied);
        values[11] = unsigned_numeric(copy.sample.accepted);
        for (i = 0; i < 4; i++) rejects[i] = unsigned_numeric(copy.sample.rejected[i]);
        values[12] = PointerGetDatum(construct_array(rejects, 4, NUMERICOID, -1, false, TYPALIGN_INT));
        values[13] = unsigned_numeric(copy.sample.bytes_backend);
        values[14] = unsigned_numeric(copy.sample.bytes_peer);
        for (i = 0; i < 10; i++) { buckets[i] = unsigned_numeric(copy.sample.buckets[i]); bounds[i] = Float8GetDatum(limits[i]); }
        values[15] = PointerGetDatum(construct_array(bounds, 10, FLOAT8OID, 8, FLOAT8PASSBYVAL, TYPALIGN_DOUBLE));
        values[16] = PointerGetDatum(construct_array(buckets, 10, NUMERICOID, -1, false, TYPALIGN_INT));
        values[17] = unsigned_numeric(copy.sample.count);
        memcpy(&sum, &copy.sample.sum_bits, 8);
        values[18] = Float8GetDatum(sum);
    }
    PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(BlessTupleDesc(desc), values, nulls)));
}
#else
#define publish_readiness(ready) ((void) 0)
#endif

/* Match Rust's strict dotted-decimal Ipv4Addr parser, without DNS or I/O. */
#ifndef PG_IROH_LAB
static bool
parse_ipv4(const char *value, const char **end, bool dedicated, bool require_loopback)
{
    const char *p = value;
    unsigned int octets[4];
    int i;

    for (i = 0; i < 4; i++)
    {
        const char *start = p;
        unsigned int n = 0;
        while (*p >= '0' && *p <= '9')
        {
            n = n * 10 + (*p++ - '0');
            if (p - start > 3 || n > 255)
                return false;
        }
        if (p == start || (p - start > 1 && *start == '0'))
            return false;
        octets[i] = n;
        if (i < 3 && *p++ != '.')
            return false;
    }
    *end = p;
    return (!require_loopback || octets[0] == 127) &&
        (!dedicated || octets[1] != 0 || octets[2] != 0 || octets[3] != 1);
}

static bool
check_path(char **value, void **extra, GucSource source)
{
    if ((*value)[0] == '\0' || (*value)[0] == '/')
        return true;
    GUC_check_errdetail("Use an absolute path, or an empty value when unconfigured.");
    return false;
}

static bool
check_address(char **value, void **extra, GucSource source)
{
    const char *p;
    const char *port;
    unsigned int n = 0;

    if (!parse_ipv4(*value, &p, false, true) || *p++ != ':')
        goto invalid;
    port = p;
    while (*p >= '0' && *p <= '9')
    {
        n = n * 10 + (*p++ - '0');
        if (n > 65535)
            goto invalid;
    }
    if (p != port && *p == '\0')
        return true;
invalid:
    GUC_check_errdetail("Use a dotted-decimal IPv4 loopback address and port from 0 through 65535 (for example 127.0.0.1:5432).");
    return false;
}

static bool
check_udp_address(char **value, void **extra, GucSource source)
{
    const char *p;
    const char *port;
    unsigned int n = 0;

    if (!parse_ipv4(*value, &p, false, false) || *p++ != ':')
        goto invalid;
    port = p;
    while (*p >= '0' && *p <= '9')
    {
        n = n * 10 + (*p++ - '0');
        if (n > 65535)
            goto invalid;
    }
    if (p != port && *p == '\0')
        return true;
invalid:
    GUC_check_errdetail("Use a dotted-decimal IPv4 address and port from 0 through 65535 (for example 127.0.0.1:5432).");
    return false;
}

static bool
check_source(char **value, void **extra, GucSource source)
{
    const char *end;

    if (parse_ipv4(*value, &end, true, true) && *end == '\0')
        return true;
    GUC_check_errdetail("Use a dedicated dotted-decimal IPv4 loopback address in 127/8 other than 127.0.0.1.");
    return false;
}
#define PATH_CHECK check_path
#define ADDRESS_CHECK check_address
#define UDP_ADDRESS_CHECK check_udp_address
#define SOURCE_CHECK check_source
#define TIME_FLAGS (GUC_SUPERUSER_ONLY | GUC_UNIT_MS)
#else
/* The historical probe keeps its original settings and dummy-helper semantics. */
#define PATH_CHECK NULL
#define ADDRESS_CHECK NULL
#define UDP_ADDRESS_CHECK NULL
#define SOURCE_CHECK NULL
#define TIME_FLAGS GUC_SUPERUSER_ONLY
#endif

static time_t
monotonic_millis(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        ereport(FATAL, (errmsg(MODULE_NAME " monotonic clock failed: %m")));
    return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
static volatile sig_atomic_t stopping = false;
#ifdef PG_IROH_LAB
static volatile sig_atomic_t fail_requested = false;
#endif
static pid_t helper = -1;
static int helper_status = -1;
static unsigned long generation = 0;
static bool helper_entered = false;
static bool helper_ready = false;
#ifndef PG_IROH_LAB
static int64 helper_epoch;
static uint64 last_sequence, last_sample_ms;
#endif

static void
clear_helper_status(void)
{
    if (helper_status >= 0)
        close(helper_status);
    helper_status = -1;
    helper_entered = helper_ready = false;
    publish_readiness(false);
#ifndef PG_IROH_LAB
    last_sequence = last_sample_ms = 0;
#endif
}

#ifndef PG_IROH_LAB
/* Decode one little-endian PGIS0001 word, independent of host alignment. */
static uint64
read_status_word(const unsigned char **cursor)
{
    uint64 value = 0;
    int i;

    for (i = 0; i < 8; i++)
        value |= (uint64) (*cursor)[i] << (8 * i);
    *cursor += 8;
    return value;
}

/* PGIS0001 payload in wire order. The caller checks the header and size.
 * Keep in sync with transport/src/status.rs. Never cast wire to a C struct. */
static HelperStatsSample
decode_sample(const unsigned char *cursor)
{
    HelperStatsSample sample;
    int i;

    sample.sequence = read_status_word(&cursor);
    sample.sample_ms = read_status_word(&cursor);
    sample.open = read_status_word(&cursor);
    sample.relay_required = read_status_word(&cursor);
    sample.relay_known = read_status_word(&cursor);
    sample.homes = read_status_word(&cursor);
    sample.connected = read_status_word(&cursor);
    sample.errors = read_status_word(&cursor);
    sample.auth_denied = read_status_word(&cursor);
    sample.accepted = read_status_word(&cursor);
    for (i = 0; i < 4; i++)
        sample.rejected[i] = read_status_word(&cursor);
    sample.bytes_backend = read_status_word(&cursor);
    sample.bytes_peer = read_status_word(&cursor);
    for (i = 0; i < 10; i++)
        sample.buckets[i] = read_status_word(&cursor);
    sample.count = read_status_word(&cursor);
    sample.sum_bits = read_status_word(&cursor);
    return sample;
}

static bool
publish_packet(const unsigned char *packet, ssize_t length, bool live)
{
    HelperStatsSample sample;
    uint64 now = monotonic_ms();
    double sum;
    siginfo_t info = {0};
    TimestampTz observed;
    int i;

    if (length != 232 || memcmp(packet, "PGIS0001", 8) != 0)
        return false;

    sample = decode_sample(packet + 8);
    memcpy(&sum, &sample.sum_bits, 8);
    if (!sample.sequence || sample.sequence <= last_sequence || sample.sample_ms < last_sample_ms ||
        sample.sample_ms > now || now - sample.sample_ms > 3000)
        return false;

    if (sample.open > 1 || sample.relay_required > 1 || sample.relay_known > 1 ||
        sample.homes > 64 || sample.connected > sample.homes || sample.errors > sample.homes ||
        sample.auth_denied > sample.homes ||
        (!sample.open && (sample.relay_known || sample.homes)) ||
        (!sample.relay_required && sample.homes) ||
        (sample.open && sample.relay_known != (!sample.relay_required || sample.homes > 0)))
        return false;

    if (!isfinite(sum) || sum < 0 || (sample.count == 0 && sum != 0))
        return false;
    for (i = 0; i < 10; i++)
        if (sample.buckets[i] > sample.count || (i > 0 && sample.buckets[i] < sample.buckets[i - 1]))
            return false;
    if (!live || waitid(P_PID, helper, &info, WEXITED | WNOHANG | WNOWAIT) != 0 || info.si_pid != 0)
        return true;
    last_sequence = sample.sequence;
    last_sample_ms = sample.sample_ms;
    observed = GetCurrentTimestamp() - (int64) (now - sample.sample_ms) * 1000;
    if (readiness != NULL)
    {
        SpinLockAcquire(&readiness->mutex);
        readiness->sample = sample;
        readiness->generation = helper_epoch;
        readiness->observed = observed;
        readiness->sampled = true;
        SpinLockRelease(&readiness->mutex);
    }
    return true;
}
#endif

/* Bounded work even if a misconfigured executable floods the socket. No EOF
 * (including an empty datagram) conveys exec success or readiness. */
static void
drain_helper_status(bool live)
{
    int i;
    for (i = 0; helper_status >= 0 && i < 8; i++)
    {
        unsigned char message[232];
        ssize_t n = recv(helper_status, message, sizeof(message), MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return;
        if (n == 1 && message[0] == 'S' && !helper_entered && !helper_ready)
        {
            helper_entered = true;
            elog(LOG, MODULE_NAME " lifecycle event=helper_entered generation=%lu pid=%d", generation, (int) helper);
        }
        else if (n == 1 && message[0] == 'R' && helper_entered && !helper_ready)
        {
            siginfo_t info = {0};
            /* Recheck after receiving, without reaping: queued readiness from
             * an already-dead child cannot promote this generation. The main
             * loop retains ownership of waitpid/exit decoding. */
            if (!live || waitid(P_PID, helper, &info, WEXITED | WNOHANG | WNOWAIT) != 0 || info.si_pid != 0)
                continue;
            helper_ready = true;
            publish_readiness(true);
            elog(LOG, MODULE_NAME " lifecycle event=endpoint_ready generation=%lu pid=%d", generation, (int) helper);
        }
#ifndef PG_IROH_LAB
        else if (helper_entered && publish_packet(message, n, live))
        { /* Current generation snapshot, independent of startup readiness. */ }
#else
        else if (n == 232 && memcmp(message, "PGIS0001", 8) == 0)
        { /* Historical lifecycle-only wrapper does not expose SQL statistics. */ }
#endif
        else
        {
            elog(LOG, MODULE_NAME " lifecycle event=status_unavailable generation=%lu pid=%d received_bytes=%zd expected_status=S/R/PGIS0001; check installed supervisor/helper compatibility and preceding helper stderr", generation, (int) helper, n);
            clear_helper_status();
        }
    }
}

static void
log_helper_exit(int status)
{
    if (WIFEXITED(status))
        elog(LOG, MODULE_NAME " lifecycle event=helper_exit generation=%lu pid=%d exit_code=%d ready_cleared=true", generation, (int) helper, WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        elog(LOG, MODULE_NAME " lifecycle event=helper_exit generation=%lu pid=%d signal=%d core_dumped=%s ready_cleared=true", generation, (int) helper, WTERMSIG(status), WCOREDUMP(status) ? "true" : "false");
    else
        elog(LOG, MODULE_NAME " lifecycle event=helper_exit generation=%lu pid=%d wait_status=%d ready_cleared=true", generation, (int) helper, status);
}

static void
handle_signal(SIGNAL_ARGS)
{
    int saved_errno = errno;
    if (postgres_signal_arg == SIGTERM)
        stopping = true;
    else if (postgres_signal_arg == SIGHUP)
        reload_requested = true;
    else if (postgres_signal_arg == SIGINT)
        restart_requested = true;
#ifdef PG_IROH_LAB
    else if (postgres_signal_arg == SIGUSR2)
        fail_requested = true;
#endif
    SetLatch(MyLatch);
    errno = saved_errno;
}

static void
stop_helper(int code, Datum arg)
{
    clear_helper_status();
    if (helper > 0)
    {
        int status = 0;
        int i;
        pid_t result = 0;
        kill(helper, SIGTERM);
        for (i = 0; i < 20; i++)
        {
            result = waitpid(helper, &status, WNOHANG);
            if (result == helper || (result < 0 && errno == ECHILD))
                break;
            pg_usleep(100000L);
        }
        if (result == 0 || (result < 0 && errno != ECHILD))
        {
            kill(helper, SIGKILL);
            do
                result = waitpid(helper, &status, 0);
            while (result < 0 && errno == EINTR);
        }
        if (result == helper)
        {
            log_helper_exit(status);
            elog(LOG, MODULE_NAME " helper reaped on shutdown pid=%d", (int) helper);
        }
        else if (result < 0 && errno == ECHILD)
            elog(LOG, MODULE_NAME " helper already absent on shutdown pid=%d", (int) helper);
        else
            elog(WARNING, MODULE_NAME " could not reap helper pid=%d: %m", (int) helper);
        helper = -1;
    }
}

static bool
helper_config_valid(void)
{
    struct stat st;

    if (stream_receive_window > receive_window)
    {
        elog(LOG, MODULE_NAME " stream_receive_window must not exceed receive_window");
        return false;
    }
    if (keepalive_interval_ms >= idle_timeout_ms)
    {
        elog(LOG, MODULE_NAME " keepalive_interval_ms must be less than idle_timeout_ms");
        return false;
    }
#ifndef PG_IROH_LAB
    if (helper_path[0] == '\0')
    {
        elog(LOG, "pg_iroh helper_path must be configured before enabling transport");
        return false;
    }
#endif
    if (helper_path[0] != '\0')
    {
        if (helper_path[0] != '/' || stat(helper_path, &st) != 0 ||
            !S_ISREG(st.st_mode) || (st.st_mode & 0022) != 0 ||
            (st.st_uid != 0 && st.st_uid != geteuid()) || access(helper_path, X_OK) != 0)
        {
            elog(LOG, MODULE_NAME " helper must be an absolute, administrator-owned executable without group/world write permission");
            return false;
        }
        /* Credential-changing execs can clear the death signal on both OSes. */
        if ((st.st_mode & (S_ISUID | S_ISGID)) != 0)
        {
            elog(LOG, MODULE_NAME " helper must not have set-ID bits");
            return false;
        }
        /* Linux executable capabilities can also change credentials at exec. */
#if defined(__linux__)
        errno = 0;
        if (getxattr(helper_path, "security.capability", NULL, 0) >= 0 ||
            (errno != ENODATA && errno != ENOTSUP))
        {
            elog(LOG, MODULE_NAME " helper must have no file capabilities and readable capability metadata");
            return false;
        }
#endif
        if (key_file[0] != '/' || lstat(key_file, &st) != 0 ||
            !S_ISREG(st.st_mode) || (st.st_mode & 0077) != 0 || st.st_uid != geteuid())
        {
            elog(LOG, MODULE_NAME " key must be an absolute private regular file owned by the postgres OS user");
            return false;
        }
    }
    return true;
}

static _Noreturn void
exec_helper_child(pid_t parent, int status_fd, long max_fd, char *const helper_args[])
{
    sigset_t mask;
    int fd;
    int signo;

    /* No PostgreSQL APIs in the child; exec replaces inherited mappings. */
    if (pg_iroh_arm_parent_death(parent) != 0)
        _exit(125);
    /* Only fd 3 survives exec; all PostgreSQL descriptors still close.
     * dup2 clears CLOEXEC unless already at 3, so handle that case too. */
    if (status_fd != 3 && dup2(status_fd, 3) != 3)
        _exit(126);
    if (fcntl(3, F_SETFD, 0) < 0)
        _exit(126);
    for (fd = 4; fd < max_fd; fd++)
        close(fd);
    /* Reset all inherited handlers before unblocking signals. */
    for (signo = 1; signo < NSIG; signo++)
        if (signo != SIGKILL && signo != SIGSTOP)
            signal(signo, SIG_DFL);
    close(STDIN_FILENO);
    if (open("/dev/null", O_RDONLY) != STDIN_FILENO)
        _exit(126);
    sigemptyset(&mask);
    /* Keep reload pending across exec until the helper subscribes. */
    sigaddset(&mask, SIGHUP);
    sigprocmask(SIG_SETMASK, &mask, NULL);
    if (helper_path[0] != '\0')
        execv(helper_path, helper_args);
#ifdef PG_IROH_LAB
    else
    {
        close(3);
        execl("/bin/sleep", "pg-iroh-dummy", "infinity", (char *) NULL);
    }
#endif
    _exit(127);
}

static void
launch_helper(char *const helper_args[])
{
    pid_t parent = getpid();
    long max_fd = sysconf(_SC_OPEN_MAX);
    pid_t child;
    int channel[2];
    sigset_t blocked, oldmask;
    int fork_errno;

    if (max_fd < 0)
        ereport(FATAL, (errmsg(MODULE_NAME " cannot determine descriptor limit")));
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, channel) != 0)
    {
        elog(LOG, MODULE_NAME " could not create helper status channel: %m");
        return;
    }
    /* Do not let an inherited PG signal handler run in the pre-exec child. */
    sigfillset(&blocked);
    if (sigprocmask(SIG_SETMASK, &blocked, &oldmask) != 0)
    {
        close(channel[0]);
        close(channel[1]);
        elog(LOG, MODULE_NAME " could not block signals before fork: %m");
        return;
    }
    child = fork();
    if (child == 0)
        exec_helper_child(parent, channel[1], max_fd, helper_args);

    fork_errno = errno;
    sigprocmask(SIG_SETMASK, &oldmask, NULL);
    errno = fork_errno;
    if (child < 0)
    {
        close(channel[0]);
        close(channel[1]);
        elog(LOG, MODULE_NAME " fork failed: %m");
        return;
    }
    close(channel[1]);
    helper_status = channel[0];
    helper = child;
    generation++;
    elog(LOG, MODULE_NAME " lifecycle event=child_forked generation=%lu pid=%d", generation, (int) helper);
}

static void
start_helper(void)
{
    char connections[16], setup[16], idle[16], drain[16], relay[16], keepalive[16];
    char pending[16], peer_connections[16], streams[16], peer_streams[16];
    char stream_receive[16], receive[16], send[16];
    char *helper_args[] = {
        helper_path, "supervised-v3", key_file, udp_address, allowed_peer,
        backend_address, backend_source, "--relay-urls", relay_urls,
        "--max-connections", connections, "--max-pending-handshakes", pending,
        "--max-connections-per-peer", peer_connections, "--max-streams", streams,
        "--max-streams-per-peer", peer_streams, "--setup-timeout-ms", setup,
        "--idle-timeout-ms", idle, "--drain-timeout-ms", drain,
        "--relay-timeout-ms", relay, "--keepalive-interval-ms", keepalive,
        "--stream-receive-window", stream_receive, "--receive-window", receive,
        "--send-window", send,
        "--status-fd", "3", NULL
    };
    /* Clear A before any attempt to start B, including validation failures. */
    clear_helper_status();
#ifndef PG_IROH_LAB
    helper_epoch = (int64) monotonic_ms() * 1000;
#endif
    /* Format before fork: no PostgreSQL/library allocation in the child. */
    snprintf(connections, sizeof(connections), "%d", max_connections);
    snprintf(pending, sizeof(pending), "%d", max_pending_handshakes);
    snprintf(peer_connections, sizeof(peer_connections), "%d", max_connections_per_peer);
    snprintf(streams, sizeof(streams), "%d", max_streams);
    snprintf(peer_streams, sizeof(peer_streams), "%d", max_streams_per_peer);
    snprintf(setup, sizeof(setup), "%d", setup_timeout_ms);
    snprintf(idle, sizeof(idle), "%d", idle_timeout_ms);
    snprintf(drain, sizeof(drain), "%d", drain_timeout_ms);
    snprintf(relay, sizeof(relay), "%d", relay_timeout_ms);
    snprintf(keepalive, sizeof(keepalive), "%d", keepalive_interval_ms);
    snprintf(stream_receive, sizeof(stream_receive), "%d", stream_receive_window);
    snprintf(receive, sizeof(receive), "%d", receive_window);
    snprintf(send, sizeof(send), "%d", send_window);
    if (helper_config_valid())
        launch_helper(helper_args);
}

void
_PG_init(void)
{
    BackgroundWorker worker = {0};
    if (!process_shared_preload_libraries_in_progress)
        return;
    DefineCustomBoolVariable(GUC_ENABLED, "Run an exec helper.",
                             NULL, &supervise, false, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                             NULL, NULL, NULL);
    DefineCustomStringVariable(GUC_PREFIX "helper_path", "Absolute administrator-installed transport executable.",
                               NULL, &helper_path, "", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, PATH_CHECK, NULL, NULL);
    DefineCustomStringVariable(GUC_PREFIX "key_file", "Private persistent endpoint key.",
                               NULL, &key_file, "", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, PATH_CHECK, NULL, NULL);
    DefineCustomStringVariable(GUC_POLICY, "Absolute administrator-owned peer policy file.",
                               NULL, &allowed_peer, "", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, PATH_CHECK, NULL, NULL);
    DefineCustomStringVariable(GUC_PREFIX "udp_address", "Local Iroh bind address.",
                               NULL, &udp_address, "127.0.0.1:7432", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, UDP_ADDRESS_CHECK, NULL, NULL);
    DefineCustomStringVariable(GUC_PREFIX "backend_address", "Local PostgreSQL TCP target.",
                               NULL, &backend_address, "127.0.0.1:5432", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, ADDRESS_CHECK, NULL, NULL);
    DefineCustomStringVariable(GUC_PREFIX "backend_source", "Dedicated IPv4 loopback source for HBA selection.",
                               NULL, &backend_source, "127.0.0.2", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, SOURCE_CHECK, NULL, NULL);
    DefineCustomStringVariable(GUC_PREFIX "relay_urls", "Relay selector: direct, default, custom URLs, or mixed: followed by a relay map.",
                               NULL, &relay_urls, "default", PGC_POSTMASTER, GUC_SUPERUSER_ONLY, NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "max_connections", "Maximum authenticated server connections (and local forward tunnels).",
                            NULL, &max_connections, 64, 1, 1024, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "max_pending_handshakes", "Maximum concurrent pending server handshakes.",
                            NULL, &max_pending_handshakes, 16, 1, 1024, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "max_connections_per_peer", "Maximum authenticated server connections per peer.",
                            NULL, &max_connections_per_peer, 8, 1, 1024, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "max_streams", "Maximum active server backend streams.",
                            NULL, &max_streams, 64, 1, 1024, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "max_streams_per_peer", "Maximum active server backend streams per peer.",
                            NULL, &max_streams_per_peer, 8, 1, 1024, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "stream_receive_window", "QUIC stream_receive_window in bytes.",
                            NULL, &stream_receive_window, 262144, 4096, 16777216, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "receive_window", "QUIC receive_window in bytes.",
                            NULL, &receive_window, 262144, 4096, 16777216, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "send_window", "QUIC send_window in bytes.",
                            NULL, &send_window, 262144, 4096, 16777216, PGC_POSTMASTER, GUC_SUPERUSER_ONLY,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "setup_timeout_ms", "Total tunnel setup deadline in milliseconds.",
                            NULL, &setup_timeout_ms, 10000, 1, 120000, PGC_POSTMASTER, TIME_FLAGS,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "idle_timeout_ms", "QUIC idle timeout in milliseconds.",
                            NULL, &idle_timeout_ms, 10000, 1, 120000, PGC_POSTMASTER, TIME_FLAGS,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "drain_timeout_ms", "Final outbound acknowledgement deadline in milliseconds.",
                            NULL, &drain_timeout_ms, 10000, 1, 120000, PGC_POSTMASTER, TIME_FLAGS,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "relay_timeout_ms", "Relay registration deadline in milliseconds.",
                            NULL, &relay_timeout_ms, 20000, 1, 120000, PGC_POSTMASTER, TIME_FLAGS,
                            NULL, NULL, NULL);
    DefineCustomIntVariable(GUC_PREFIX "keepalive_interval_ms", "QUIC keepalive interval in milliseconds.",
                            NULL, &keepalive_interval_ms, 1000, 1, 120000, PGC_POSTMASTER, TIME_FLAGS,
                            NULL, NULL, NULL);
#ifndef PG_IROH_LAB
    previous_request_hook = shmem_request_hook;
    shmem_request_hook = readiness_request;
    previous_startup_hook = shmem_startup_hook;
    shmem_startup_hook = readiness_startup;
    MarkGUCPrefixReserved("pg_iroh");
    if (!supervise)
        return;
#endif
    worker.bgw_flags = BGWORKER_SHMEM_ACCESS;
    worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
    worker.bgw_restart_time = 1;
    snprintf(worker.bgw_name, BGW_MAXLEN, MODULE_NAME);
    snprintf(worker.bgw_type, BGW_MAXLEN, MODULE_NAME);
    snprintf(worker.bgw_library_name, MAXPGPATH, MODULE_NAME);
#ifdef PG_IROH_LAB
    snprintf(worker.bgw_function_name, BGW_MAXLEN, "pg_iroh_probe_main");
#else
    snprintf(worker.bgw_function_name, BGW_MAXLEN, "pg_iroh_main");
#endif
    RegisterBackgroundWorker(&worker);
}

void
pg_iroh_main(Datum arg)
{
    unsigned int delay = 1;
    uint32 supervisor_wait_event = PG_WAIT_EXTENSION;
    time_t next_start = 0;
    time_t started = 0;
    /* Register in the worker, after PostgreSQL shared-memory initialization.
     * PG16 has no public custom wait-event API. */
#if PG_VERSION_NUM >= 170000
    supervisor_wait_event = WaitEventExtensionNew("PgIrohSupervisorMain");
#endif
    publish_readiness(false);
    pqsignal(SIGTERM, handle_signal);
#ifdef PG_IROH_LAB
    pqsignal(SIGUSR2, handle_signal);
#endif
    pqsignal(SIGINT, handle_signal);
    pqsignal(SIGHUP, handle_signal);
    /* Reap only our own child in the main loop. */
#if PG_VERSION_NUM >= 190000
    pqsignal(SIGCHLD, PG_SIG_DFL);
#else
    pqsignal(SIGCHLD, SIG_DFL);
#endif
    before_shmem_exit(stop_helper, (Datum) 0);
    BackgroundWorkerUnblockSignals();
    elog(LOG, MODULE_NAME " started pid=%d supervise=%d", MyProcPid, supervise);
    while (!stopping)
    {
        int status;
        ResetLatch(MyLatch);
        if (reload_requested)
        {
            reload_requested = false;
            if (helper > 0 && kill(helper, SIGHUP) != 0 && errno != ESRCH)
                elog(WARNING, MODULE_NAME " could not forward policy reload: %m");
        }
        if (restart_requested)
        {
            restart_requested = false;
            stop_helper(0, (Datum) 0);
            next_start = 0;
            delay = 1;
            elog(LOG, MODULE_NAME " administrator requested helper restart; all tunnels disconnected");
        }
#ifdef PG_IROH_LAB
        if (fail_requested)
            ereport(FATAL, (errmsg(MODULE_NAME " requested handled failure")));
#endif
        if (supervise && helper > 0)
        {
            pid_t reaped = waitpid(helper, &status, WNOHANG);
            if (reaped == helper)
            {
                /* Keep startup evidence from a fast-failing exec, but never
                 * promote queued readiness after the child has exited. */
                drain_helper_status(false);
                /* Missing S is not proof of a version mismatch: exec, loader,
                 * signal or status-channel failure can also precede entry. */
                if (helper_status >= 0 && !helper_entered)
                    elog(LOG, MODULE_NAME " lifecycle event=helper_startup_unconfirmed generation=%lu pid=%d expected_launch=supervised-v3 expected_status=S/R/PGIS0001; check installed supervisor/helper compatibility and preceding helper stderr", generation, (int) helper);
                clear_helper_status();
                log_helper_exit(status);
                helper = -1;
                if (monotonic_millis() - started >= 60000)
                    delay = 1;
                next_start = monotonic_millis() + delay * 1000;
                elog(LOG, MODULE_NAME " retry in %u seconds", delay);
                delay = Min(delay * 2, 30);
            }
            else if (reaped == 0)
                drain_helper_status(true);
            else if (errno != EINTR)
            {
                clear_helper_status();
                elog(LOG, MODULE_NAME " lifecycle event=helper_wait_failed generation=%lu pid=%d: %m", generation, (int) helper);
                helper = -1;
                next_start = monotonic_millis() + delay * 1000;
            }
        }
        if (supervise && helper < 0 && monotonic_millis() >= next_start)
        {
            start_helper();
            started = monotonic_millis();
            if (helper < 0)
            {
                next_start = started + delay * 1000;
                elog(LOG, MODULE_NAME " retry in %u seconds", delay);
                delay = Min(delay * 2, 30);
            }
        }
        WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH,
                  200L, supervisor_wait_event);
    }
    proc_exit(0);
}
