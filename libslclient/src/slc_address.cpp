// SPDX-License-Identifier: MIT
// Bitcoin address -> scriptPubKey: bech32 (BIP 173), bech32m (BIP 350),
// base58check P2PKH / P2SH.

#include "slc.h"

#include <string.h>

namespace slc {

namespace {

const char* const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const uint32_t BECH32_CONST = 1;
const uint32_t BECH32M_CONST = 0x2bc830a3;

uint32_t polymod_step(uint32_t pre) {
    uint8_t b = uint8_t(pre >> 25);
    return ((pre & 0x1FFFFFF) << 5) ^ (-((b >> 0) & 1) & 0x3b6a57b2UL) ^ (-((b >> 1) & 1) & 0x26508e6dUL) ^
           (-((b >> 2) & 1) & 0x1ea119faUL) ^ (-((b >> 3) & 1) & 0x3d4233ddUL) ^ (-((b >> 4) & 1) & 0x2a1462b3UL);
}

char lower(char c) { return (c >= 'A' && c <= 'Z') ? char(c - 'A' + 'a') : c; }

// Returns the witness program length written to `prog`, or 0 on error.
size_t decode_segwit(const char* addr, AddrNet* net, int* version, uint8_t prog[40]) {
    size_t len = strlen(addr);
    if (len < 8 || len > 90) return 0;
    bool has_lower = false, has_upper = false;
    size_t sep = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = addr[i];
        if (c < 33 || c > 126) return 0;
        if (c >= 'a' && c <= 'z') has_lower = true;
        if (c >= 'A' && c <= 'Z') has_upper = true;
        if (c == '1') sep = i;
    }
    if (has_lower && has_upper) return 0;
    if (sep < 1 || sep + 7 > len) return 0;

    char hrp[8];
    if (sep >= sizeof(hrp)) return 0;
    for (size_t i = 0; i < sep; ++i) hrp[i] = lower(addr[i]);
    hrp[sep] = 0;
    if (strcmp(hrp, "bc") == 0) *net = ADDR_MAINNET;
    else if (strcmp(hrp, "tb") == 0) *net = ADDR_TESTNET;
    else if (strcmp(hrp, "bcrt") == 0) *net = ADDR_REGTEST;
    else return 0;

    uint32_t chk = 1;
    for (size_t i = 0; i < sep; ++i) chk = polymod_step(chk) ^ (uint8_t(hrp[i]) >> 5);
    chk = polymod_step(chk);
    for (size_t i = 0; i < sep; ++i) chk = polymod_step(chk) ^ (uint8_t(hrp[i]) & 0x1f);

    uint8_t data[90];
    size_t dlen = 0;
    for (size_t i = sep + 1; i < len; ++i) {
        const char* p = strchr(CHARSET, lower(addr[i]));
        if (p == 0 || *p == 0) return 0;
        data[dlen] = uint8_t(p - CHARSET);
        chk = polymod_step(chk) ^ data[dlen];
        ++dlen;
    }
    if (dlen < 7) return 0;
    dlen -= 6;  // strip checksum

    int ver = data[0];
    if (ver > 16) return 0;
    uint32_t want = ver == 0 ? BECH32_CONST : BECH32M_CONST;
    if (chk != want) return 0;

    // 5-bit -> 8-bit, no padding allowed beyond 4 zero bits.
    uint32_t acc = 0;
    int bits = 0;
    size_t plen = 0;
    for (size_t i = 1; i < dlen; ++i) {
        acc = (acc << 5) | data[i];
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            if (plen >= 40) return 0;
            prog[plen++] = uint8_t((acc >> bits) & 0xFF);
        }
    }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xFF) != 0) return 0;
    if (plen < 2 || plen > 40) return 0;
    if (ver == 0 && plen != 20 && plen != 32) return 0;
    *version = ver;
    return plen;
}

// Base58 decode into `out` (big-endian). Returns decoded length or 0.
size_t base58_decode(const char* s, uint8_t* out, size_t cap) {
    static const char* const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    uint8_t buf[40];
    size_t blen = 0;  // little-endian big number in buf[0..blen)
    size_t zeros = 0;
    while (s[zeros] == '1') ++zeros;
    for (const char* p = s; *p; ++p) {
        const char* d = strchr(ALPHABET, *p);
        if (d == 0 || *d == 0) return 0;
        uint32_t carry = uint32_t(d - ALPHABET);
        for (size_t i = 0; i < blen; ++i) {
            carry += uint32_t(buf[i]) * 58;
            buf[i] = uint8_t(carry);
            carry >>= 8;
        }
        while (carry) {
            if (blen >= sizeof(buf)) return 0;
            buf[blen++] = uint8_t(carry);
            carry >>= 8;
        }
    }
    // Leading '1's were counted in blen as zero digits only if not absorbed.
    size_t total = zeros + blen;
    if (total > cap) return 0;
    memset(out, 0, zeros);
    for (size_t i = 0; i < blen; ++i) out[zeros + i] = buf[blen - 1 - i];
    return total;
}

}  // namespace

size_t address_to_script(const char* address, uint8_t* spk, size_t cap, AddrNet* net_out) {
    AddrNet net = ADDR_INVALID;
    if (net_out) *net_out = ADDR_INVALID;
    if (address == 0) return 0;

    int version = 0;
    uint8_t prog[40];
    size_t plen = decode_segwit(address, &net, &version, prog);
    if (plen) {
        if (cap < plen + 2) return 0;
        spk[0] = version == 0 ? 0x00 : uint8_t(0x50 + version);
        spk[1] = uint8_t(plen);
        memcpy(spk + 2, prog, plen);
        if (net_out) *net_out = net;
        return plen + 2;
    }

    uint8_t raw[25];
    if (strlen(address) < 26 || strlen(address) > 35) return 0;
    if (base58_decode(address, raw, sizeof(raw)) != 25) return 0;
    uint8_t chk[32];
    sha256d(raw, 21, chk);
    if (memcmp(chk, raw + 21, 4) != 0) return 0;
    switch (raw[0]) {
        case 0x00: net = ADDR_MAINNET; break;  // P2PKH
        case 0x6f: net = ADDR_TESTNET; break;
        case 0x05: net = ADDR_MAINNET; break;  // P2SH
        case 0xc4: net = ADDR_TESTNET; break;
        default: return 0;
    }
    bool p2sh = raw[0] == 0x05 || raw[0] == 0xc4;
    if (p2sh) {
        if (cap < 23) return 0;
        spk[0] = 0xa9;  // OP_HASH160
        spk[1] = 0x14;
        memcpy(spk + 2, raw + 1, 20);
        spk[22] = 0x87;  // OP_EQUAL
        if (net_out) *net_out = net;
        return 23;
    }
    if (cap < 25) return 0;
    spk[0] = 0x76;  // OP_DUP
    spk[1] = 0xa9;  // OP_HASH160
    spk[2] = 0x14;
    memcpy(spk + 3, raw + 1, 20);
    spk[23] = 0x88;  // OP_EQUALVERIFY
    spk[24] = 0xac;  // OP_CHECKSIG
    if (net_out) *net_out = net;
    return 25;
}

AddrNet network_from_magic(uint32_t magic) {
    if (magic == MAGIC_MAINNET) return ADDR_MAINNET;
    if (magic == MAGIC_REGTEST) return ADDR_REGTEST;
    return ADDR_TESTNET;
}

const char* network_name(uint32_t magic) {
    switch (magic) {
        case MAGIC_MAINNET: return "mainnet";
        case MAGIC_TESTNET3: return "testnet3";
        case MAGIC_TESTNET4: return "testnet4";
        case MAGIC_TESTNET5: return "testnet5";
        case MAGIC_SIGNET: return "signet";
        case MAGIC_REGTEST: return "regtest";
    }
    return "unknown";
}

}  // namespace slc
