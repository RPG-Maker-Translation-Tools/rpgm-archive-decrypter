/* Extract an archive into a new directory, skipping unsafe names and names that are not UTF-8.
 *
 * extract <Game.rgss3a> <new directory> */

#include "files.h"

#include <rpgmard/rpgmard.h>

#include <errno.h>
#include <locale.h>
#include <string.h>
#ifdef _WIN32
#include <direct.h>
#define make_directory(path) _mkdir(path)
#else
#include <sys/stat.h>
#define make_directory(path) mkdir(path, 0700)
#endif

/* Decode Shift JIS names here instead if the archive uses them. */
static bool is_utf8(const uint8_t* text, size_t length) {
    for (size_t index = 0; index < length;) {
        uint8_t lead = text[index];
        size_t tail = lead < 0x80                    ? 0
                      : lead >= 0xC2 && lead <= 0xDF ? 1
                      : (lead & 0xF0) == 0xE0        ? 2
                      : lead >= 0xF0 && lead <= 0xF4 ? 3
                                                     : SIZE_MAX;
        if (tail > 3 || tail >= length - index)
            return false;
        for (size_t offset = 1; offset <= tail; offset++)
            if ((text[index + offset] & 0xC0) != 0x80)
                return false;
        /* Overlong forms, surrogates and code points past U+10FFFF. */
        if (tail && ((lead == 0xE0 && text[index + 1] < 0xA0) || (lead == 0xED && text[index + 1] > 0x9F) ||
                     (lead == 0xF0 && text[index + 1] < 0x90) || (lead == 0xF4 && text[index + 1] > 0x8F)))
            return false;
        index += tail + 1;
    }
    return true;
}

/* Creates the entry's directories under `root`, then the file. The path has already been checked. */
static bool extract(const char* root, const RpgmardArchiveEntry* entry) {
    char path[4096];
    int prefix = snprintf(path, sizeof path, "%s/", root);
    if (prefix < 0 || (size_t)prefix + entry->path_len >= sizeof path)
        return false;
    memcpy(path + prefix, entry->path, entry->path_len);
    path[(size_t)prefix + entry->path_len] = '\0';

    for (char* cursor = path + prefix; *cursor; cursor++) {
        if (*cursor != '\\' && *cursor != '/')
            continue;
        *cursor = '\0';
        if (make_directory(path) != 0 && errno != EEXIST)
            return false;
        *cursor = '/';
    }
    return save_new(path, entry->data, entry->data_len);
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: extract <Game.rgss3a> <new directory>\n");
        return 2;
    }
#ifdef _WIN32
    /* Lets `fopen` take the archive's UTF-8 names. */
    setlocale(LC_ALL, ".UTF-8");
#endif
    size_t size = 0;
    uint8_t* bytes = read_file(argv[1], &size);
    RpgmardDecrypter reader;
    bool ok = bytes && rpgmard_decrypter_init(&reader) == RPGMARD_STATUS_OK &&
              rpgmard_decrypter_start(&reader, bytes, size) == RPGMARD_STATUS_OK &&
              /* Run from a directory only you can write to. An existing one is refused. */
              make_directory(argv[2]) == 0;

    RpgmardArchiveEntry entry;
    while (ok && rpgmard_decrypter_next_entry(&reader, &entry)) {
        if (!is_utf8(entry.path, entry.path_len) || !rpgmard_entry_path_is_safe(entry.path, entry.path_len))
            fprintf(stderr, "Skipping an entry with an unusable name\n");
        else if (!extract(argv[2], &entry))
            fprintf(stderr, "Skipping %.*s: cannot create it\n", (int)entry.path_len, (const char*)entry.path);
    }
    if (!ok)
        fprintf(stderr, "Cannot read the archive or create the directory\n");
    free(bytes);
    return ok ? 0 : 1;
}
