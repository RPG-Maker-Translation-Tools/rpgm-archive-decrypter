#include "files.h"

#include <rpgmard/rpgmard.h>

static bool repack(uint8_t* bytes, size_t size, const char* output) {
    RpgmardDecrypter reader;
    RpgmardArchiveEntry entry;
    if (rpgmard_decrypter_init(&reader) != RPGMARD_STATUS_OK ||
        rpgmard_decrypter_start(&reader, bytes, size) != RPGMARD_STATUS_OK ||
        !rpgmard_decrypter_next_entry(&reader, &entry))
        return false;

    // Keep the archive alive while the selected entry borrows its path and data.
    if (!rpgmard_entry_path_is_safe(entry.path, entry.path_len))
        return false;
    printf("Selected %zu bytes from the first entry\n", entry.data_len);
    size_t length = rpgmard_encrypted_buffer_size(&entry, 1, RPGMARD_ENGINE_VXACE);
    if (!length || length == SIZE_MAX)
        return false;
    uint8_t* packed = malloc(length);
    if (!packed)
        return false;
    bool ok = rpgmard_encrypt(&entry, 1, RPGMARD_ENGINE_VXACE, packed, length) == RPGMARD_STATUS_OK &&
              save_new(output, packed, length);
    free(packed);
    return ok;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: basic Game.rgss3a selection.rgss3a\n");
        return 2;
    }
    size_t size;
    uint8_t* bytes = read_file(argv[1], &size);
    bool ok = bytes && repack(bytes, size, argv[2]);
    free(bytes);
    if (!ok)
        fprintf(stderr, "Cannot read the first entry or create the new archive\n");
    return ok ? 0 : 1;
}
