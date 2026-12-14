#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "ianus_registry_store_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static struct ianus_store_workspace workspace;
static const struct ianus_registry_state empty = { .metadata.schema = IANUS_METADATA_SCHEMA };
static struct ianus_registry_state first;
static uint8_t encoded[IANUS_REGISTRY_JSON_LIMIT];

static bool initialize(struct ianus_registry_store *store)
{
    struct ianus_store_readback observed;
    const enum ianus_store_read_result result = ianus_registry_store_load(store, &first, &observed);
    if (result != IANUS_STORE_READ_ABSENT) return result == IANUS_STORE_READ_OK;

    struct ianus_registry_writer writer;
    const struct ianus_writer_fingerprint absent = {0};
    first = empty;
    first.metadata.generation = 1u;
    return ianus_registry_writer_init(&writer, ianus_registry_store_io(), store, 0u,
                                     absent, NULL, NULL) &&
        ianus_registry_store_publish(store, &writer, &empty, &first,
                                     (struct ianus_writer_bytes){0}, encoded,
                                     sizeof(encoded)) == IANUS_WRITER_SAVED;
}

int main(void)
{
    const char settings[] = "/etc/ianus-vnext";
    (void)umask(0077u);
    if (geteuid() != 0 || (mkdir(settings, 0700) != 0 && errno != EEXIST)) return 1;
    const int directory = open(settings, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY);
    if (directory < 0) return 1;

    struct stat status;
    struct ianus_registry_store store;
    if (fstat(directory, &status) != 0 || status.st_uid != 0 || (status.st_mode & 07777u) != 0700u ||
        (mkdirat(directory, "objects", 0700) != 0 && errno != EEXIST) ||
        !ianus_registry_store_open(&store, directory, geteuid(), &workspace)) {
        (void)close(directory);
        return 1;
    }

    const bool initialized = initialize(&store);
    const bool store_closed = ianus_registry_store_close(&store);
    const bool directory_closed = close(directory) == 0;
    return initialized && store_closed && directory_closed ? 0 : 1;
}
