/* Write an archive, then read it forward-only and with seeking on fixed buffers.
 *
 * stream <new.rgss3a> */

#include <rpgmard/rpgmard.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const uint8_t* data;
    size_t left;
} Memory;

static size_t memory_read(void* context, uint8_t* buffer, size_t length) {
    Memory* memory = context;
    size_t count = length < memory->left ? length : memory->left;
    memcpy(buffer, memory->data, count);
    memory->data += count;
    memory->left -= count;
    return count;
}

static size_t file_read(void* context, uint8_t* buffer, size_t length) {
    size_t count = fread(buffer, 1, length, context);
    return count == 0 && ferror(context) ? SIZE_MAX : count;
}

static size_t file_write(void* context, const uint8_t* buffer, size_t length) {
    size_t count = fwrite(buffer, 1, length, context);
    return count == 0 && ferror(context) ? SIZE_MAX : count;
}

static bool file_seek(void* context, int64_t offset, RpgmardSeekFrom origin, uint64_t* position) {
    int whence = origin == RPGMARD_SEEK_FROM_START     ? SEEK_SET
                 : origin == RPGMARD_SEEK_FROM_CURRENT ? SEEK_CUR
                                                       : SEEK_END;
    if (fseek(context, (long)offset, whence) != 0)
        return false;
    long now = ftell(context);
    *position = (uint64_t)now;
    return now >= 0;
}

static bool show(void* context, const uint8_t* path, size_t path_len, uint32_t size, RpgmardReader payload) {
    (void)context;
    uint8_t head[5];
    size_t count = payload.read(payload.context, head, sizeof head);
    if (count == SIZE_MAX)
        return false;
    printf(
        "%.*s: %u bytes, starts with %.*s\n",
        (int)path_len,
        (const char*)path,
        (unsigned)size,
        (int)count,
        (const char*)head
    );
    return true;
}

static bool skip(void* context, const uint8_t* path, size_t path_len, uint32_t size, RpgmardReader payload) {
    (void)context;
    (void)payload;
    printf("%.*s: %u bytes, skipped\n", (int)path_len, (const char*)path, (unsigned)size);
    return true;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: stream <new.rgss3a>\n");
        return 2;
    }
    Memory actors = { (const uint8_t*)"actors", 6 }, items = { (const uint8_t*)"items", 5 };
    const RpgmardStreamEntry entries[] = {
        { (const uint8_t*)"Data\\Actors.rvdata2", 19, 6, { &actors, memory_read } },
        { (const uint8_t*)"Data\\Items.rvdata2", 18, 5, { &items, memory_read } },
    };
    FILE* file = fopen(argv[1], "wbx");
    bool ok = file && rpgmard_encrypt_stream(entries, 2, RPGMARD_ENGINE_VXACE, (RpgmardWriter){ file, file_write }) ==
                          RPGMARD_STATUS_OK;
    if (file)
        ok = fclose(file) == 0 && ok;

    file = ok ? fopen(argv[1], "rb") : NULL;
    ok = file != NULL;
    /* A forward-only reader needs room for every path and one record per entry. */
    uint8_t paths[64] = { 0 };
    RpgmardRecord records[2] = { 0 };
    ok =
        ok && rpgmard_decrypt_stream((RpgmardReader){ file, file_read }, paths, sizeof paths, records, 2, NULL, show) ==
                  RPGMARD_STATUS_OK;
    /* A seekable reader needs room for the longest path only. */
    ok = ok && fseek(file, 0, SEEK_SET) == 0 &&
         rpgmard_decrypt_seek((RpgmardSeekReader){ file, file_read, file_seek }, paths, sizeof paths, NULL, skip) ==
             RPGMARD_STATUS_OK;
    if (file)
        fclose(file);
    if (!ok)
        fprintf(stderr, "Cannot write or read the archive\n");
    return ok ? 0 : 1;
}
