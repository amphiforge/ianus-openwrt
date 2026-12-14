#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "ianus_awg_ownership_vnext.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint64_t signature = UINT64_C(0x49414e5553415747);

static const char *leaf(enum ianus_awg_slot slot)
{
    switch (slot) {
    case IANUS_AWG_PROPOSED: return "awg-proposed";
    case IANUS_AWG_LIVE: return "awg-live";
    case IANUS_AWG_RETIRING: return "awg-retiring";
    }
    return NULL;
}

static bool transfer(int fd, uint8_t *bytes, size_t size, bool output)
{
    size_t offset = 0u;
    unsigned int interrupted = 0u;
    while (offset < size) {
        ssize_t count = output ? write(fd, bytes + offset, size - offset) : read(fd, bytes + offset, size - offset);
        if (count > 0) offset += (size_t)count;
        else if (count == 0 || errno != EINTR || ++interrupted == 16u) return false;
    }
    return true;
}

enum ianus_awg_record ianus_awg_lease_read(int dir, enum ianus_awg_slot slot, struct ianus_awg_lease *out)
{
    int fd = openat(dir, leaf(slot), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? IANUS_AWG_RECORD_ABSENT : IANUS_AWG_RECORD_UNKNOWN;
    struct stat info, named;
    uint64_t data[6];
    uint8_t end;
    bool valid = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
        info.st_nlink == 1 && (info.st_mode & 07777u) == 0600u && info.st_size == (off_t)sizeof(data) &&
        transfer(fd, (uint8_t *)data, sizeof(data), false) && read(fd, &end, 1u) == 0 &&
        fstatat(dir, leaf(slot), &named, AT_SYMLINK_NOFOLLOW) == 0 && info.st_dev == named.st_dev &&
        info.st_ino == named.st_ino && data[0] == signature && data[1] != 0u &&
        (data[2] != 0u || data[3] != 0u) && data[5] != 0u;
    if (close(fd) != 0 || !valid) return IANUS_AWG_RECORD_UNKNOWN;
    *out = (struct ianus_awg_lease){ .number = data[1], .original = { data[2], data[3] },
        .namespace_device = data[4], .namespace_inode = data[5] };
    return IANUS_AWG_RECORD_HELD;
}

bool ianus_awg_lease_create(int dir, const struct ianus_awg_lease *lease)
{
    int fd = openat(dir, leaf(IANUS_AWG_PROPOSED), O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    uint64_t data[] = { signature, lease->number, lease->original.high, lease->original.low,
                        lease->namespace_device, lease->namespace_inode };
    bool written = transfer(fd, (uint8_t *)data, sizeof(data), true) && fsync(fd) == 0;
    return close(fd) == 0 && written && fsync(dir) == 0;
}

static bool equal_record(int dir, enum ianus_awg_slot slot, const struct ianus_awg_lease *expected)
{
    struct ianus_awg_lease actual;
    return ianus_awg_lease_read(dir, slot, &actual) == IANUS_AWG_RECORD_HELD &&
        actual.number == expected->number && actual.original.high == expected->original.high &&
        actual.original.low == expected->original.low && actual.namespace_device == expected->namespace_device &&
        actual.namespace_inode == expected->namespace_inode;
}

static bool move_record(int dir, enum ianus_awg_slot from, enum ianus_awg_slot to,
                        const struct ianus_awg_lease *lease)
{
    struct ianus_awg_lease occupied;
    return equal_record(dir, from, lease) && ianus_awg_lease_read(dir, to, &occupied) == IANUS_AWG_RECORD_ABSENT &&
        renameat(dir, leaf(from), dir, leaf(to)) == 0 && fsync(dir) == 0;
}

bool ianus_awg_lease_promote(int dir, const struct ianus_awg_lease *lease)
{
    return move_record(dir, IANUS_AWG_PROPOSED, IANUS_AWG_LIVE, lease);
}

bool ianus_awg_lease_defer_live(int dir, const struct ianus_awg_lease *lease)
{
    return move_record(dir, IANUS_AWG_LIVE, IANUS_AWG_RETIRING, lease);
}

bool ianus_awg_lease_remove(int dir, enum ianus_awg_slot slot, const struct ianus_awg_lease *lease)
{
    return equal_record(dir, slot, lease) && unlinkat(dir, leaf(slot), 0) == 0 && fsync(dir) == 0;
}
