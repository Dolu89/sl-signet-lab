// SPDX-License-Identifier: MIT
// Coinbase, Merkle root and header assembly for Stratum Local jobs
// (BIP Stratum Local, sections 2.2, 3.1, 3.4, 3.5, 4.1, 4.3).

#include "slc.h"

#include <math.h>
#include <string.h>

namespace slc {

namespace {

inline void wr32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i));
}

size_t compact_size_len(uint64_t n) { return n < 253 ? 1 : (n <= 0xFFFF ? 3 : (n <= 0xFFFFFFFFull ? 5 : 9)); }

size_t write_compact_size(uint8_t* p, uint64_t n) {
    if (n < 253) {
        p[0] = uint8_t(n);
        return 1;
    }
    if (n <= 0xFFFF) {
        p[0] = 0xFD;
        p[1] = uint8_t(n);
        p[2] = uint8_t(n >> 8);
        return 3;
    }
    p[0] = 0xFE;
    wr32(p + 1, uint32_t(n));
    return 5;
}

bool read_compact_size(const uint8_t* p, size_t avail, uint64_t* v, size_t* used) {
    if (avail < 1) return false;
    if (p[0] < 253) {
        *v = p[0];
        *used = 1;
        return true;
    }
    size_t n = p[0] == 0xFD ? 2 : (p[0] == 0xFE ? 4 : 8);
    if (avail < 1 + n) return false;
    uint64_t x = 0;
    for (size_t i = 0; i < n; ++i) x |= uint64_t(p[1 + i]) << (8 * i);
    *v = x;
    *used = 1 + n;
    return true;
}

// Parses `count` serialized TxOuts and sums their values. False if malformed.
bool sum_outputs(const uint8_t* p, size_t len, uint16_t count, uint64_t* sum) {
    size_t off = 0;
    uint64_t total = 0;
    for (uint16_t i = 0; i < count; ++i) {
        if (len - off < 8) return false;
        uint64_t value = 0;
        for (int b = 0; b < 8; ++b) value |= uint64_t(p[off + b]) << (8 * b);
        off += 8;
        uint64_t spk_len;
        size_t used;
        if (!read_compact_size(p + off, len - off, &spk_len, &used)) return false;
        off += used;
        if (spk_len > len - off) return false;
        off += size_t(spk_len);
        if (value > 2100000000000000ull || total + value < total) return false;
        total += value;
    }
    if (off != len) return false;
    *sum = total;
    return true;
}

bool append(uint8_t* buf, size_t cap, uint16_t* len, const uint8_t* data, size_t n) {
    if (size_t(*len) + n > cap) return false;
    if (n) memcpy(buf + *len, data, n);
    *len = uint16_t(*len + n);
    return true;
}

void write_en2(uint8_t* p, uint64_t en2, uint8_t width) {
    for (uint8_t i = 0; i < width; ++i) p[i] = uint8_t(en2 >> (8 * i));
}

}  // namespace

// ---- targets ---------------------------------------------------------------

double difficulty_from_target(const uint8_t t[32]) {
    double v = 0.0;
    for (int i = 31; i >= 0; --i) v = v * 256.0 + double(t[i]);
    if (v <= 0.0) return 0.0;
    // difficulty-1 target = 0xffff * 2^208
    return ldexp(65535.0, 208) / v;
}

void target_from_nbits(uint32_t nbits, uint8_t t[32]) {
    memset(t, 0, 32);
    uint32_t exponent = nbits >> 24;
    uint32_t mantissa = nbits & 0x007FFFFF;
    if (nbits & 0x00800000) return;  // negative: treat as zero target
    if (exponent <= 3) {
        mantissa >>= 8 * (3 - exponent);
        for (int i = 0; i < 3; ++i) t[i] = uint8_t(mantissa >> (8 * i));
        return;
    }
    uint32_t shift = exponent - 3;
    for (int i = 0; i < 3; ++i) {
        uint32_t pos = shift + uint32_t(i);
        if (pos < 32) t[pos] = uint8_t(mantissa >> (8 * i));
    }
}

bool hash_meets_target(const uint8_t h[32], const uint8_t t[32]) {
    for (int i = 31; i >= 0; --i) {
        if (h[i] < t[i]) return true;
        if (h[i] > t[i]) return false;
    }
    return true;
}

// ---- work ------------------------------------------------------------------

const char* prepare_result_str(PrepareResult r) {
    switch (r) {
        case PREPARE_OK: return "ok";
        case PREPARE_BAD_JOB: return "bad-job";
        case PREPARE_NEEDS_PAYOUT: return "needs-payout-address";
        case PREPARE_TOO_BIG: return "job-too-big";
        case PREPARE_SCRIPTSIG: return "scriptsig-bounds";
        case PREPARE_WEIGHT: return "coinbase-weight";
    }
    return "?";
}

const char* share_status_str(uint16_t s) {
    switch (s) {
        case SHARE_ACCEPTED: return "accepted";
        case SHARE_STALE: return "stale";
        case SHARE_REJECTED: return "rejected";
    }
    return "?";
}

PrepareResult prepare_work(const MiningJob& job, const uint8_t* en1, size_t en1_len, const MinerConfig& cfg,
                           Work* w) {
    memset(w, 0, sizeof(*w));
    if (en1_len < 1 || en1_len > 8) return PREPARE_BAD_JOB;
    if (job.prev_hash.len != 32 || job.merkle_path.len % 32 != 0) return PREPARE_BAD_JOB;
    if (job.merkle_path.len / 32 > SLC_MAX_MERKLE) return PREPARE_TOO_BIG;

    // Reward invariant (BIP 4.3): unallocatedSats + sum(templateVouts) == totalSats.
    uint64_t template_sum = 0;
    if (!sum_outputs(job.template_vouts.data, job.template_vouts.len, job.template_vout_count, &template_sum))
        return PREPARE_BAD_JOB;
    if (job.unallocated_sats > job.total_sats || template_sum > job.total_sats ||
        job.unallocated_sats + template_sum != job.total_sats)
        return PREPARE_BAD_JOB;

    w->job_id = job.job_id;
    w->version = job.version;
    w->ntime = job.ntime;
    w->nbits = job.nbits;
    w->height = job.height;
    w->total_sats = job.total_sats;
    memcpy(w->prev_hash, job.prev_hash.data, 32);
    w->merkle_count = uint8_t(job.merkle_path.len / 32);
    for (uint8_t i = 0; i < w->merkle_count; ++i) memcpy(w->merkle[i], job.merkle_path.data + 32u * i, 32);
    target_from_nbits(job.nbits, w->network_target);
    memcpy(w->en1, en1, en1_len);
    w->en1_len = uint8_t(en1_len);

    // Payout: claim the whole unallocated reward with one output (servers
    // default to rejecting shares that leave sats unclaimed).
    w->miner_vout_count = 0;
    w->miner_vouts_len = 0;
    w->payout_sats = 0;
    if (job.unallocated_sats > 0) {
        if (cfg.payout_script_len == 0) return PREPARE_NEEDS_PAYOUT;
        uint8_t* p = w->miner_vouts;
        for (int b = 0; b < 8; ++b) p[b] = uint8_t(job.unallocated_sats >> (8 * b));
        size_t n = 8 + write_compact_size(p + 8, cfg.payout_script_len);
        memcpy(p + n, cfg.payout_script, cfg.payout_script_len);
        w->miner_vouts_len = uint8_t(n + cfg.payout_script_len);
        w->miner_vout_count = 1;
        w->payout_sats = job.unallocated_sats;
    }

    const size_t fixed = size_t(job.script_sig_head.len) + job.template_graffiti.len + job.script_sig_tail.len;
    if (job.script_sig_len > 0) {
        // Closed mode (legacy SV1 upstream): exact scriptSig length, no graffiti.
        if (job.script_sig_len <= fixed + en1_len) return PREPARE_SCRIPTSIG;
        size_t en2 = job.script_sig_len - fixed - en1_len;
        if (en2 > 8) return PREPARE_SCRIPTSIG;
        w->en2_len = uint8_t(en2);
        w->graffiti_len = 0;
    } else {
        // Open mode: 4-byte rolling counter plus optional graffiti, within
        // graffitiBudget, the 100-byte consensus limit and the weight budget.
        w->en2_len = 4;
        size_t graffiti = cfg.graffiti_len;
        if (graffiti > job.graffiti_budget) graffiti = job.graffiti_budget;
        size_t base = fixed + en1_len + w->en2_len;
        if (base > 100) return PREPARE_SCRIPTSIG;
        if (base + graffiti > 100) graffiti = 100 - base;
        if (base + graffiti < 2) return PREPARE_SCRIPTSIG;
        memcpy(w->graffiti, cfg.graffiti, graffiti);
        w->graffiti_len = uint8_t(graffiti);
    }

    // Weight budget (BIP 4.3): a job our additions do not fit is not hashed;
    // dropping graffiti or outputs to make them fit is not allowed.
    size_t vout_delta = compact_size_len(uint64_t(job.template_vout_count) + w->miner_vout_count) -
                        compact_size_len(job.template_vout_count);
    size_t additions = (size_t(w->en1_len) + w->en2_len + w->graffiti_len + w->miner_vouts_len + vout_delta) * 4;
    if (additions > job.coinbase_weight_budget) return PREPARE_WEIGHT;

    // cb1 = version | vin | prevout | scriptSig length | head | sessionExtranonce
    const size_t script_len = fixed + w->en1_len + w->en2_len + w->graffiti_len;
    uint8_t tmp[16];
    w->cb1_len = 0;
    wr32(tmp, job.coinbase_version);
    tmp[4] = 0x01;
    if (!append(w->cb1, sizeof(w->cb1), &w->cb1_len, tmp, 5)) return PREPARE_TOO_BIG;
    uint8_t prevout[36];
    memset(prevout, 0, 32);
    memset(prevout + 32, 0xFF, 4);
    if (!append(w->cb1, sizeof(w->cb1), &w->cb1_len, prevout, 36)) return PREPARE_TOO_BIG;
    size_t n = write_compact_size(tmp, script_len);
    if (!append(w->cb1, sizeof(w->cb1), &w->cb1_len, tmp, n)) return PREPARE_TOO_BIG;
    if (!append(w->cb1, sizeof(w->cb1), &w->cb1_len, job.script_sig_head.data, job.script_sig_head.len))
        return PREPARE_TOO_BIG;
    if (!append(w->cb1, sizeof(w->cb1), &w->cb1_len, w->en1, w->en1_len)) return PREPARE_TOO_BIG;

    // cb2 = templateGraffiti | minerGraffiti | tail | sequence | vout count | minerVouts | templateVouts | locktime
    w->cb2_len = 0;
    if (!append(w->cb2, SLC_MAX_CB2, &w->cb2_len, job.template_graffiti.data, job.template_graffiti.len) ||
        !append(w->cb2, SLC_MAX_CB2, &w->cb2_len, w->graffiti, w->graffiti_len) ||
        !append(w->cb2, SLC_MAX_CB2, &w->cb2_len, job.script_sig_tail.data, job.script_sig_tail.len))
        return PREPARE_TOO_BIG;
    wr32(tmp, job.coinbase_sequence);
    n = 4 + write_compact_size(tmp + 4, uint64_t(job.template_vout_count) + w->miner_vout_count);
    if (!append(w->cb2, SLC_MAX_CB2, &w->cb2_len, tmp, n) ||
        !append(w->cb2, SLC_MAX_CB2, &w->cb2_len, w->miner_vouts, w->miner_vouts_len) ||
        !append(w->cb2, SLC_MAX_CB2, &w->cb2_len, job.template_vouts.data, job.template_vouts.len))
        return PREPARE_TOO_BIG;
    wr32(tmp, job.coinbase_lock_time);
    if (!append(w->cb2, SLC_MAX_CB2, &w->cb2_len, tmp, 4)) return PREPARE_TOO_BIG;

    // Absolute extended coinbase weight: legacy bytes x 4 + 36 WU witness.
    size_t legacy = size_t(w->cb1_len) + w->en2_len + w->cb2_len;
    w->coinbase_weight_need = uint32_t(legacy * 4 + 36);
    return PREPARE_OK;
}

void work_header(const Work& w, uint64_t en2, uint8_t header[80]) {
    // txid = SHA256d(cb1 || en2 || cb2), streamed to avoid a copy.
    Sha256 c;
    uint8_t en2b[8];
    uint8_t h[32];
    write_en2(en2b, en2, w.en2_len);
    sha256_init(&c);
    sha256_update(&c, w.cb1, w.cb1_len);
    sha256_update(&c, en2b, w.en2_len);
    sha256_update(&c, w.cb2, w.cb2_len);
    sha256_final(&c, h);
    sha256_init(&c);
    sha256_update(&c, h, 32);
    sha256_final(&c, h);

    uint8_t pair[64];
    for (uint8_t i = 0; i < w.merkle_count; ++i) {
        memcpy(pair, h, 32);
        memcpy(pair + 32, w.merkle[i], 32);
        sha256d(pair, 64, h);
    }

    wr32(header, w.version);
    memcpy(header + 4, w.prev_hash, 32);
    memcpy(header + 36, h, 32);
    wr32(header + 68, w.ntime);
    wr32(header + 72, w.nbits);
    wr32(header + 76, 0);
}

size_t work_encode_share(const Work& w, uint64_t en2, uint32_t nonce, uint8_t share_id, uint8_t target_id,
                         uint8_t* out, size_t cap) {
    uint8_t extranonce[16];
    memcpy(extranonce, w.en1, w.en1_len);
    write_en2(extranonce + w.en1_len, en2, w.en2_len);
    SubmitShareFields f;
    f.share_id = share_id;
    f.target_id = target_id;
    f.job_id = w.job_id;
    f.nonce = nonce;
    f.ntime = w.ntime;
    f.version = w.version;
    f.miner_extranonce = extranonce;
    f.miner_extranonce_len = uint32_t(w.en1_len) + w.en2_len;
    f.miner_graffiti = w.graffiti;
    f.miner_graffiti_len = w.graffiti_len;
    f.miner_vout_count = w.miner_vout_count;
    f.miner_vouts = w.miner_vouts;
    f.miner_vouts_len = w.miner_vouts_len;
    f.coinbase_weight_need = w.coinbase_weight_need;
    return encode_submit_share(out, cap, f);
}

void hex_encode(const uint8_t* data, size_t len, char* out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 15];
    }
    out[2 * len] = 0;
}

}  // namespace slc
