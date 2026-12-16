// NOLINTBEGIN(bugprone-unsafe-functions)
/* Build it against the generated header and the static library to check that
 * they work together: cbindgen --config capi/cbindgen.toml --crate rpgmard-capi
 * --output <dir>/rpgmard/rpgmard.h cargo build -p rpgmard-capi cc -std=c11 -Wall
 * -Wextra -I<dir> capi/tests/c_api.c target/debug/librpgmard.a <system libs> */
#include <rpgmard/rpgmard.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            return 1; \
        } \
    } while (0)

static int round_trip(uint32_t engine) {
    RpgmardArchiveEntry entries[] = {
        { .path = (const uint8_t*)"Graphics\\a.png",
          .path_len = 14,
          .data = (const uint8_t*)"0123456789",
          .data_len = 10 },
        /* An empty file may come with a NULL pointer. */
        { .path = (const uint8_t*)"empty", .path_len = 5, .data = NULL, .data_len = 0 },
    };
    size_t entries_len = sizeof(entries) / sizeof(entries[0]);

    size_t buffer_len = rpgmard_encrypted_buffer_size(entries, entries_len, engine);
    CHECK(buffer_len != 0);

    uint8_t* buffer = malloc(buffer_len);
    CHECK(buffer != NULL);
    CHECK(rpgmard_encrypt(entries, entries_len, engine, buffer, buffer_len) == RPGMARD_STATUS_OK);  // NOLINT(clang-analyzer-unix.Malloc)

    /* The decrypter lives on the stack. */
    RpgmardDecrypter decrypter;
    CHECK(rpgmard_decrypter_init(&decrypter) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_start(&decrypter, buffer, buffer_len) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_entries_left(&decrypter) == entries_len);

    RpgmardArchiveEntry entry;
    for (size_t index = 0; index < entries_len; index++) {
        CHECK(rpgmard_decrypter_next_entry(&decrypter, &entry));
        CHECK(entry.path_len == entries[index].path_len);
        CHECK(memcmp(entry.path, entries[index].path, entry.path_len) == 0);
        CHECK(entry.data_len == entries[index].data_len);
        CHECK(entry.data_len == 0 || memcmp(entry.data, entries[index].data, entry.data_len) == 0);
    }
    CHECK(!rpgmard_decrypter_next_entry(&decrypter, &entry));

    free(buffer);
    return 0;
}

/* Callbacks over a FILE, which is the `user` pointer. */
static size_t file_read(void* user, uint8_t* buf, size_t len) {
    size_t count = fread(buf, 1, len, (FILE*)user);
    return ferror((FILE*)user) ? SIZE_MAX : count;
}

static size_t file_write(void* user, const uint8_t* buf, size_t len) {
    size_t count = fwrite(buf, 1, len, (FILE*)user);
    return count == len ? count : SIZE_MAX;
}

static bool extract_file(void* output, const uint8_t* path, size_t path_len, uint32_t size, RpgmardReader data) {
    if (path_len != 1 || *path != 'x' || size != 5) {
        return false;
    }
    uint8_t chunk[2];
    size_t read;
    while ((read = data.read(data.context, chunk, sizeof(chunk))) != 0) {
        if (read == SIZE_MAX || file_write(output, chunk, read) != read) {
            return false;
        }
    }
    return true;
}

static int stream_round_trip(uint32_t engine) {
    FILE *input = tmpfile(), *archive = tmpfile(), *output = tmpfile();
    CHECK(input && archive && output);  // NOLINT(clang-analyzer-unix.Stream)
    CHECK(fwrite("hello", 1, 5, input) == 5);
    rewind(input);
    RpgmardStreamEntry entry = { (const uint8_t*)"x", 1, 5, { input, file_read } };
    RpgmardWriter writer = { archive, file_write };
    CHECK(rpgmard_encrypt_stream(&entry, 1, engine, writer) == RPGMARD_STATUS_OK);  // NOLINT(clang-analyzer-unix.Errno)
    rewind(archive);
    uint8_t paths[1] = { 0 };
    RpgmardRecord records[1] = { 0 };
    RpgmardReader reader = { archive, file_read };
    CHECK(rpgmard_decrypt_stream(reader, paths, sizeof(paths), records, 1, output, extract_file) == RPGMARD_STATUS_OK);  // NOLINT(clang-analyzer-unix.Errno)
    rewind(output);
    char actual[6];
    CHECK(fread(actual, 1, sizeof(actual), output) == 5);  // NOLINT(clang-analyzer-unix.Errno)
    CHECK(memcmp(actual, "hello", 5) == 0);
    fclose(output);
    fclose(archive);
    fclose(input);
    return 0;
}

int main(void) {
    CHECK(!rpgmard_set_allocator(NULL, NULL));
    CHECK(round_trip(RPGMARD_ENGINE_OLDER) == 0);
    CHECK(round_trip(RPGMARD_ENGINE_VXACE) == 0);

    CHECK(stream_round_trip(RPGMARD_ENGINE_OLDER) == 0);
    CHECK(stream_round_trip(RPGMARD_ENGINE_VXACE) == 0);

    /* Errors. */
    RpgmardArchiveEntry entry = { 0 };
    CHECK(rpgmard_encrypted_buffer_size(&entry, 1, 2) == 0);
    CHECK(rpgmard_encrypt(&entry, 1, 2, (uint8_t[1]){ 0 }, 1) == RPGMARD_STATUS_INVALID_ENGINE);

    /* Extensions and paths. */
    CHECK(rpgmard_engine_from_extension((const uint8_t*)"rgss2a", 6) == RPGMARD_ENGINE_OLDER);
    CHECK(rpgmard_engine_from_extension((const uint8_t*)"zip", 3) == 0);
    CHECK(rpgmard_entry_path_is_safe((const uint8_t*)"../escape", 9) == false);
    CHECK(rpgmard_entry_path_is_safe((const uint8_t*)"Data\\a.rvdata2", 14) == true);

    uint8_t garbage[8] = { 0 };
    RpgmardDecrypter decrypter;
    CHECK(rpgmard_decrypter_init(&decrypter) == RPGMARD_STATUS_OK);
    CHECK(rpgmard_decrypter_start(&decrypter, garbage, sizeof(garbage)) == RPGMARD_STATUS_INVALID_HEADER);
    CHECK(!rpgmard_decrypter_next_entry(&decrypter, &entry));
    CHECK(strlen(rpgmard_status_message(RPGMARD_STATUS_INVALID_HEADER)) > 0);

    /* A non-UTF-8 extension is not an engine, and neither a null path nor an
     * empty one is safe. */
    CHECK(rpgmard_engine_from_extension((const uint8_t*)"\xff", 1) == 0);
    CHECK(!rpgmard_entry_path_is_safe(NULL, 0));
    CHECK(!rpgmard_entry_path_is_safe((const uint8_t*)"", 0));

    puts("ok");
    return 0;
}

// NOLINTEND(bugprone-unsafe-functions)
