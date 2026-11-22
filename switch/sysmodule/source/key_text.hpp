// WireGuard keys as text: 32 bytes in standard base64 (44 characters).
#pragma once
#include <cstddef>
#include <cstdint>

namespace ams::key_text {

    constexpr size_t Len = 44;

    // `out` takes Len + 1 bytes (NUL-terminated).
    inline void Encode(const uint8_t *key, char *out) {
        static constexpr char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t n = 0;
        for (size_t i = 0; i < 32; i += 3) {
            const uint32_t v = (uint32_t{key[i]} << 16) | (i + 1 < 32 ? uint32_t{key[i + 1]} << 8 : 0) | (i + 2 < 32 ? uint32_t{key[i + 2]} : 0);
            out[n++] = B64[v >> 18 & 63];
            out[n++] = B64[v >> 12 & 63];
            out[n++] = i + 1 < 32 ? B64[v >> 6 & 63] : '=';
            out[n++] = i + 2 < 32 ? B64[v & 63] : '=';
        }
        out[n] = 0;
    }

}
