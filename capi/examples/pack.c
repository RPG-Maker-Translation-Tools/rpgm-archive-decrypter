/* Pack a tileset from disk, without reading it into memory first.
 *
 * pack <Tileset1.png> <Tileset.rgss3a> */

#include <rpgmard/rpgmard.h>

#include <stdint.h>
#include <stdio.h>

static size_t read_cb(void* context, uint8_t* buffer, size_t length) {
    size_t count = fread(buffer, 1, length, context);
    return count == 0 && ferror(context) ? SIZE_MAX : count;
}

static size_t write_cb(void* context, const uint8_t* buffer, size_t length) {
    size_t count = fwrite(buffer, 1, length, context);
    return count == 0 && ferror(context) ? SIZE_MAX : count;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: pack <Tileset1.png> <Tileset.rgss3a>\n");
        return 2;
    }
    FILE* source = fopen(argv[1], "rb");
    long size = source && fseek(source, 0, SEEK_END) == 0 ? ftell(source) : -1;
    FILE* output = size >= 0 && (unsigned long)size <= UINT32_MAX && fseek(source, 0, SEEK_SET) == 0
                       ? fopen(argv[2], "wbx")
                       : NULL;

    bool ok = false;
    if (output) {
        const char path[] = "Graphics\\Tilesets\\Tileset1.png";
        const RpgmardStreamEntry entry = {
            .path = (const uint8_t*)path,
            .path_len = sizeof path - 1,
            .size = (uint32_t)size,
            .reader = { source, read_cb },
        };
        ok = rpgmard_encrypt_stream(&entry, 1, RPGMARD_ENGINE_VXACE, (RpgmardWriter){ output, write_cb }) ==
             RPGMARD_STATUS_OK;
        ok = fclose(output) == 0 && ok;
    }
    if (source)
        fclose(source);
    if (!ok)
        fprintf(stderr, "Cannot pack the file\n");
    return ok ? 0 : 1;
}
