/* Exercise the actual rolling-record implementation against a regular file. */
#define _GNU_SOURCE
#define CRUMPET_ROLLBACK_TOOL
#define ioctl test_ioctl
#define write test_write
#define main crumpet_tool_main
#include "../recovery/nand/crumpet-mtd.c"
#undef main
#undef ioctl
#undef write
#include <stdarg.h>
#include <sys/wait.h>

static int programmed_page[8];
static uint64_t bad_block_mask = 0;
extern ssize_t write(int fd, const void *buffer, size_t length);

ssize_t test_write(int fd, const void *buffer, size_t length) {
    off_t offset = lseek(fd, 0, SEEK_CUR);
    int block = (int)(offset / 262144), page = (int)((offset % 262144) / 4096);
    if (block < 0 || block >= 8 || (bad_block_mask & (1ULL << block)) ||
        page <= programmed_page[block]) {
        errno = EIO; return -1;
    }
    ssize_t result = write(fd, buffer, length);
    if (result > 0) programmed_page[block] = page + (int)((result - 1) / 4096);
    return result;
}

int test_ioctl(int fd, unsigned long request, ...) {
    va_list arguments;
    va_start(arguments, request);
    void *value = va_arg(arguments, void *);
    va_end(arguments);
    if (request == MEMGETINFO) {
        struct mtd_info_user *info = value;
        memset(info, 0, sizeof(*info));
        info->size = 2097152; info->erasesize = 262144; info->writesize = 4096;
        return 0;
    }
    if (request == MEMGETBADBLOCK) {
        uint64_t off = *(uint64_t *)value;
        int block = (int)(off / 262144);
        return (block >= 0 && block < 64 && (bad_block_mask & (1ULL << block))) ? 1 : 0;
    }
    if (request == MEMERASE) {
        struct erase_info_user *range = value;
        int block = (int)(range->start / 262144);
        if (block < 0 || block >= 8 || (bad_block_mask & (1ULL << block))) {
            errno = EIO;
            return -1;
        }
        programmed_page[block] = -1;
        unsigned char blank[4096];
        memset(blank, 255, sizeof(blank));
        for (uint32_t n = 0; n < range->length; n += sizeof(blank)) {
            if (pwrite(fd, blank, sizeof(blank), range->start + n) != sizeof(blank)) return -1;
        }
        return 0;
    }
    errno = EINVAL;
    return -1;
}

static int write_file_bytes(const char *path, const void *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    return f && fwrite(buf, 1, len, f) == len && fclose(f) == 0 ? 0 : -1;
}

static int read_file_bytes(const char *path, void *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    return f && fread(buf, 1, len, f) == len && fclose(f) == 0 ? 0 : -1;
}

static int expect_child_failure(void (*fn)(const char *, const char *), const char *a, const char *b) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) { fn(a, b); _exit(0); }
    int st = 0;
    return (waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) != 0) ? 0 : -1;
}

static void run_bad_bcb_page(const char *dev, const char *path) { cmd_bcb("bcb-write-page", dev, path); }
static void run_oversized_logical(const char *dev, const char *path) { cmd_write_logical(dev, path); }

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned char *image = malloc(2097152), *before = malloc(262144), *record = malloc(262144);
    if (!image || !before || !record) return 3;
    const unsigned char flags[][2] = {{0x8e, 0x7f}, {0x4e, 0x7f}, {0x7f, 0x8e}, {0x8f, 0x8e}, {0x8f, 0x8e}};
    for (unsigned n = 0; n < sizeof(flags) / sizeof(flags[0]); ++n) {
        for (int i = 0; i < 8; ++i) programmed_page[i] = -1;
        memset(image, 255, 2097152);
        unsigned char *old_record = image + (n >= 3 ? (n == 3 ? 6 : 7) * 262144 : 0);
        memset(old_record, 0x5a, 262144);
        memcpy(old_record + 0x360, "\0ABB\1", 5);
        old_record[0x365] = flags[n][0]; old_record[0x366] = flags[n][1];
        memcpy(before, old_record, 262144);
        if (n >= 3) memcpy(image + 4096, old_record + 4096, 262144 - 4096);
        FILE *source = fopen(argv[1], "wb");
        if (!source || fwrite(image, 1, 2097152, source) != 2097152 || fclose(source)) return 4;
        const char *selected = (n == 2 || n == 4) ? "b" : "a";
        cmd_bcb(n == 4 ? "bcb-activate" : "bcb-select", argv[1], selected);
        int fd = open(argv[1], O_RDONLY), valid[8], spare;
        struct mtd_info_user info;
        get_info(fd, argv[1], &info);
        int chosen = rr_load(fd, &info, record, valid, &spare);
        if (n == 3 && chosen != 7) return 8;
        if (n == 4 && (chosen != 1 || record[0x366] != 0x7f)) return 9;
        close(fd);
        unsigned slot = (unsigned)(*selected - 'a');
        if ((record[0x365] & 0xf0) != (before[0x365] & 0xf0) ||
            (record[0x366] & 0xf0) != (n == 4 ? 0x70 : (before[0x366] & 0xf0))) return 5;
        if ((record[0x365 + slot] & 15) != 15 || (record[0x365 + 1 - slot] & 15) != 14) return 6;
        before[0x365] = record[0x365]; before[0x366] = record[0x366];
        if (memcmp(record, before, 262144)) return 7;
    }
    /* Verify bcb-read-page / bcb-write-page restore slot_a/slot_b at 0x365/0x366 after bcb-success. */
    for (int i = 0; i < 8; ++i) programmed_page[i] = -1;
    memset(image, 255, 2097152);
    memset(image, 0x5a, 262144);
    memcpy(image + 0x360, "\0ABB\1", 5);
    image[0x365] = 0x7f; image[0x366] = 0x7e;
    memcpy(before, image, 262144);
    FILE *src = fopen(argv[1], "wb");
    if (!src || fwrite(image, 1, 2097152, src) != 2097152 || fclose(src)) return 10;
    char page_path[512];
    snprintf(page_path, sizeof(page_path), "%s.bcbpage", argv[1]);
    cmd_bcb("bcb-read-page", argv[1], page_path);
    cmd_bcb("bcb-success", argv[1], "a");
    cmd_bcb("bcb-success", argv[1], "b");
    cmd_bcb("bcb-write-page", argv[1], page_path);
    unlink(page_path);
    int fd2 = open(argv[1], O_RDONLY), valid2[8], spare2;
    struct mtd_info_user info2;
    get_info(fd2, argv[1], &info2);
    rr_load(fd2, &info2, record, valid2, &spare2);
    close(fd2);
    if (record[0x365] != 0x7f || record[0x366] != 0x7e || memcmp(record, before, 262144)) return 11;
    /* Negative test: corrupted BCB page (bad signature) must be rejected and leave NAND intact. */
    char bad_page_path[512];
    snprintf(bad_page_path, sizeof(bad_page_path), "%s.badpage", argv[1]);
    unsigned char bad_page[4096];
    memcpy(bad_page, before, sizeof(bad_page));
    bad_page[0x361] = 'X';
    if (write_file_bytes(bad_page_path, bad_page, sizeof(bad_page))) return 12;
    int bad_bcb_rc = expect_child_failure(run_bad_bcb_page, argv[1], bad_page_path);
    unlink(bad_page_path);
    if (bad_bcb_rc) return 14;
    int fd3 = open(argv[1], O_RDONLY), valid3[8], spare3;
    struct mtd_info_user info3;
    get_info(fd3, argv[1], &info3);
    rr_load(fd3, &info3, record, valid3, &spare3);
    close(fd3);
    if (memcmp(record, before, 262144)) return 15;

    /* Bad-block tests: blocks 0 and 2 bad (8 blocks total -> 6 good blocks). */
    bad_block_mask = (1ULL << 0) | (1ULL << 2);
    for (int i = 0; i < 8; ++i) programmed_page[i] = -1;
    memset(image, 255, 2097152);
    memset(image, 0xee, 262144);
    memset(image + 2 * 262144, 0xdd, 262144);
    /* Place valid BCB in block 4 while block 0 is bad (#27). */
    memset(image + 4 * 262144, 0x5a, 262144);
    memcpy(image + 4 * 262144 + 0x360, "\0ABB\1", 5);
    image[4 * 262144 + 0x365] = 0x8f;
    image[4 * 262144 + 0x366] = 0x8e;
    if (write_file_bytes(argv[1], image, 2097152)) return 16;
    cmd_badblocks(argv[1]);
    cmd_bcb("bcb-activate", argv[1], "b");
    int fd4 = open(argv[1], O_RDONLY), valid4[8], spare4;
    struct mtd_info_user info4;
    get_info(fd4, argv[1], &info4);
    int chosen4 = rr_load(fd4, &info4, record, valid4, &spare4);
    close(fd4);
    if (chosen4 != 5 || record[0x366] != 0x7f) return 17;

    /* Logical write + logical read skipping bad blocks 0 and 2, plus bad-block & final-page padding checks. */
    char in_path[512], out_path[512];
    snprintf(in_path, sizeof(in_path), "%s.login", argv[1]);
    snprintf(out_path, sizeof(out_path), "%s.logout", argv[1]);
    size_t payload_len = 3 * 262144 + 1234;
    unsigned char *payload = malloc(payload_len), *readback = malloc(payload_len), *snap = malloc(2097152);
    if (!payload || !readback || !snap) return 18;
    for (size_t k = 0; k < payload_len; ++k)
        payload[k] = (unsigned char)((k * 37 + (k >> 18) * 53 + 11) & 0xff);
    if (write_file_bytes(in_path, payload, payload_len)) return 19;
    cmd_write_logical(argv[1], in_path);
    cmd_read_logical(argv[1], payload_len, out_path);
    if (read_file_bytes(out_path, readback, payload_len) || memcmp(payload, readback, payload_len)) return 21;
    unlink(in_path);
    unlink(out_path);
    if (read_file_bytes(argv[1], image, 2097152)) return 22;
    /* Verify bad blocks 0 & 2 remain untouched and partial tail page in block 5 is 0xFF-padded. */
    for (size_t i = 0; i < 262144; ++i)
        if (image[i] != 0xee || image[2 * 262144 + i] != 0xdd) return 23;
    for (size_t i = 1234; i < 4096; ++i)
        if (image[5 * 262144 + i] != 0xff) return 24;
    /* Verify write-logical rejects payload exceeding remaining good blocks (6 * 256 KiB) with zero NAND changes. */
    memset(snap, 0x33, 7 * 262144);
    if (write_file_bytes(in_path, snap, 7 * 262144)) return 25;
    int over_rc = expect_child_failure(run_oversized_logical, argv[1], in_path);
    unlink(in_path);
    if (over_rc || read_file_bytes(argv[1], snap, 2097152) || memcmp(image, snap, 2097152)) return 27;
    free(snap); free(payload); free(readback);
    bad_block_mask = 0;

    free(image); free(before); free(record);
    puts("Slot selection restored; both counters/success flags and other record data retained");
    return 0;
}
