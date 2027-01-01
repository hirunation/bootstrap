/*
 * bootstrap v0.1 — Castagnoli CRC32C (0x82F63B78u)
 * Compact 16-entry nibble LUT (64 B table): fast, branch-free, tiny wasm32 -Oz.
 * Zero libc · zero malloc · zero float · zero raw pointers
 */
#include "oe_crypto.h"

static const uint32_t OE_CRC32C_LUT[16] = {
    0x00000000u, 0x105EC76Fu, 0x20BD8EDEu, 0x30E349B1u,
    0x417B1DBCu, 0x5125DAD3u, 0x61C69362u, 0x7198540Du,
    0x82F63B78u, 0x92A8FC17u, 0xA24BB5A6u, 0xB21572C9u,
    0xC38D26C4u, 0xD3D3E1ABu, 0xE330A81Au, 0xF36E6F75u
};

uint32_t oe_crc32c(uint32_t init, const uint8_t *buf, size_t len) {
    uint32_t crc = ~init;
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint32_t)buf[i];
        crc = (crc >> 4u) ^ OE_CRC32C_LUT[crc & 0x0Fu];
        crc = (crc >> 4u) ^ OE_CRC32C_LUT[crc & 0x0Fu];
    }
    return ~crc;
}
