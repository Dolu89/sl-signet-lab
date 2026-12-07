// SPDX-License-Identifier: MIT
// Stratum Local wire codec: hand-rolled Cap'n Proto (single segment,
// unpacked) for the StratumMessage schema @0xbf812c39e2a4a701.
//
// Framing (spec v0.2.0, BIP 1.1): on every transport a message is the bare
// Cap'n Proto stream, [segmentCount - 1 = 0][seg0_words] (UInt32 LE each)
// followed by Segment 0, total L = 8 + 8 * seg0_words. There is no outer
// length prefix any more (v0.1.0 had a 4-byte big-endian one on TCP).
//
// Field layout (from `capnp compile -ocapnp proto/stratum.capnp`):
//   StratumMessage   8 B data, 1 ptr: union tag u16 @0, payload ptr[0]
//   RegisterRequest  8 B, 2 ptrs: nominalHashRate u64 @0; userIdentity ptr0, userAgent ptr1
//   RegisterResponse 8 B, 4 ptrs: status u16 @0, networkMagic u32 @4;
//                    serverIdentity ptr0, serverAgent ptr1, sessionExtranonce ptr2, rejectReason ptr3
//   MiningJob       64 B, 6 ptrs: see decode_mining_job()
//   SubmitShare     24 B, 3 ptrs: shareId u8 @0, targetId u8 @1, minerVoutCount u16 @2, jobId @4,
//                    nonce @8, ntime @12, version @16, coinbaseWeightNeed @20;
//                    minerExtranonce ptr0, minerGraffiti ptr1, minerVouts ptr2
//   ShareResponse    8 B, 1 ptr: shareId u8 @0, blockFound bit 8, status u16 @2, jobId u32 @4; reason ptr0
//   SetTarget        8 B, 1 ptr: targetId u8 @0; target ptr0
// All schema defaults are zero, so stored values need no XOR.

#include "slc.h"

#include <string.h>

namespace slc {

namespace {

inline uint64_t rd64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

inline uint32_t rd32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

inline void wr64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = uint8_t(v >> (8 * i));
}

inline void wr32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i));
}

inline void wr16(uint8_t* p, uint16_t v) {
    p[0] = uint8_t(v);
    p[1] = uint8_t(v >> 8);
}

// Length of the longest prefix of `s` (NULL: empty) of at most `max` bytes
// that does not split a UTF-8 multi-byte sequence.
size_t utf8_prefix(const char* s, size_t max) {
    size_t len = s ? strlen(s) : 0;
    if (len <= max) return len;
    size_t n = max;
    while (n > 0 && (uint8_t(s[n]) & 0xC0) == 0x80) --n;  // s[n] is the first byte left out
    return n;
}

// ---- reader ---------------------------------------------------------------

struct Segment {
    const uint8_t* base;
    uint32_t words;
};

struct StructRef {
    const uint8_t* data;  // NULL for a null pointer
    uint32_t data_bytes;
    uint32_t ptr_word;    // index of the first pointer in the segment
    uint16_t ptr_count;
};

// Resolves the struct pointer stored at segment word `at`.
bool read_struct(const Segment& seg, uint32_t at, StructRef* out) {
    memset(out, 0, sizeof(*out));
    if (at >= seg.words) return false;
    uint64_t p = rd64(seg.base + 8ull * at);
    if (p == 0) return true;  // null: every field reads as default
    if ((p & 3) != 0) return false;  // not a struct pointer (far/other not allowed)
    int32_t offset = int32_t(uint32_t(p)) >> 2;
    uint16_t dw = uint16_t(p >> 32);
    uint16_t pw = uint16_t(p >> 48);
    int64_t target = int64_t(at) + 1 + offset;
    if (target < 0 || target + dw + pw > int64_t(seg.words)) return false;
    out->data = seg.base + 8ull * uint64_t(target);
    out->data_bytes = 8u * dw;
    out->ptr_word = uint32_t(target) + dw;
    out->ptr_count = pw;
    return true;
}

// Resolves a byte list (Data / Text) pointer at pointer slot `idx` of `s`.
bool read_blob(const Segment& seg, const StructRef& s, uint16_t idx, bool text, Blob* out) {
    out->data = 0;
    out->len = 0;
    if (s.data == 0 || idx >= s.ptr_count) return true;  // absent: empty
    uint32_t at = s.ptr_word + idx;
    uint64_t p = rd64(seg.base + 8ull * at);
    if (p == 0) return true;
    if ((p & 3) != 1) return false;           // must be a list pointer
    if (((p >> 32) & 7) != 2) return false;   // element size must be BYTE
    int32_t offset = int32_t(uint32_t(p)) >> 2;
    uint32_t count = uint32_t(p >> 35);
    int64_t target = int64_t(at) + 1 + offset;
    if (target < 0) return false;
    uint64_t start = 8ull * uint64_t(target);
    if (start + count > 8ull * seg.words) return false;
    out->data = seg.base + start;
    out->len = count;
    if (text && count > 0 && out->data[count - 1] == 0) out->len = count - 1;
    return true;
}

inline uint8_t f8(const StructRef& s, uint32_t off) { return off < s.data_bytes ? s.data[off] : 0; }
inline uint16_t f16(const StructRef& s, uint32_t off) {
    if (off + 2 > s.data_bytes) return 0;
    return static_cast<uint16_t>(s.data[off] | (s.data[off + 1] << 8));
}
inline uint32_t f32(const StructRef& s, uint32_t off) { return off + 4 <= s.data_bytes ? rd32(s.data + off) : 0; }
inline uint64_t f64(const StructRef& s, uint32_t off) { return off + 8 <= s.data_bytes ? rd64(s.data + off) : 0; }

DecodeResult decode_register_response(const Segment& seg, const StructRef& s, RegisterResponse* r) {
    r->status = f16(s, 0);
    r->network_magic = f32(s, 4);
    if (!read_blob(seg, s, 0, true, &r->server_identity) || !read_blob(seg, s, 1, true, &r->server_agent) ||
        !read_blob(seg, s, 2, false, &r->session_extranonce) || !read_blob(seg, s, 3, true, &r->reject_reason))
        return DECODE_BAD_POINTER;
    if (r->status == REG_ACCEPTED && (r->session_extranonce.len < 1 || r->session_extranonce.len > 8))
        return DECODE_BAD_FIELD;
    return DECODE_OK;
}

DecodeResult decode_mining_job(const Segment& seg, const StructRef& s, MiningJob* j) {
    j->job_id = f32(s, 0);
    j->version_rolling_mask = f32(s, 4);
    j->coinbase_version = f32(s, 8);
    j->coinbase_sequence = f32(s, 12);
    j->coinbase_lock_time = f32(s, 16);
    j->template_vout_count = f16(s, 20);
    j->tx_count = f16(s, 22);
    j->version = f32(s, 24);
    j->ntime = f32(s, 28);
    j->nbits = f32(s, 32);
    j->height = f32(s, 36);
    j->total_sats = f64(s, 40);
    j->unallocated_sats = f64(s, 48);
    j->coinbase_weight_budget = f32(s, 56);
    j->graffiti_budget = f8(s, 60);
    j->script_sig_len = f8(s, 61);
    if (!read_blob(seg, s, 0, false, &j->script_sig_head) || !read_blob(seg, s, 1, false, &j->template_graffiti) ||
        !read_blob(seg, s, 2, false, &j->script_sig_tail) || !read_blob(seg, s, 3, false, &j->template_vouts) ||
        !read_blob(seg, s, 4, false, &j->merkle_path) || !read_blob(seg, s, 5, false, &j->prev_hash))
        return DECODE_BAD_POINTER;
    // Structural bounds from BIP Appendix B.1.
    if (j->prev_hash.len != 32 || j->script_sig_head.len == 0 || j->template_vouts.len == 0) return DECODE_BAD_FIELD;
    if (j->merkle_path.len % 32 != 0 || j->merkle_path.len > 512) return DECODE_BAD_FIELD;
    if (j->tx_count == 0) return DECODE_BAD_FIELD;
    if (j->script_sig_len == 1 || j->script_sig_len > 100) return DECODE_BAD_FIELD;
    // A tree of txCount leaves has ceil(log2(txCount)) levels, one branch each.
    uint32_t levels = 0;
    while ((1u << levels) < j->tx_count) ++levels;
    if (j->merkle_path.len / 32 != levels) return DECODE_BAD_FIELD;
    return DECODE_OK;
}

DecodeResult decode_share_response(const Segment& seg, const StructRef& s, ShareResponse* r) {
    r->share_id = f8(s, 0);
    r->block_found = (f8(s, 1) & 1) != 0;
    r->status = f16(s, 2);
    r->job_id = f32(s, 4);
    if (!read_blob(seg, s, 0, true, &r->reason)) return DECODE_BAD_POINTER;
    return DECODE_OK;
}

DecodeResult decode_set_target(const Segment& seg, const StructRef& s, SetTarget* t) {
    t->target_id = f8(s, 0);
    if (!read_blob(seg, s, 0, false, &t->target)) return DECODE_BAD_POINTER;
    if (t->target.len != 32) return DECODE_BAD_FIELD;
    return DECODE_OK;
}

// ---- writer ---------------------------------------------------------------

struct Builder {
    uint8_t* seg;       // first byte of segment 0
    uint32_t cap_words;
    uint32_t used;
    bool overflow;
};

uint32_t alloc_words(Builder& b, uint32_t words) {
    if (b.overflow || b.used + words > b.cap_words) {
        b.overflow = true;
        return 0;
    }
    uint32_t at = b.used;
    memset(b.seg + 8ull * at, 0, 8ull * words);
    b.used += words;
    return at;
}

void set_struct_ptr(Builder& b, uint32_t at, uint32_t target, uint16_t data_words, uint16_t ptr_words) {
    if (b.overflow) return;
    int32_t offset = int32_t(target) - int32_t(at) - 1;
    uint64_t v = uint64_t(uint32_t(offset) << 2) | (uint64_t(data_words) << 32) | (uint64_t(ptr_words) << 48);
    wr64(b.seg + 8ull * at, v);
}

// Appends a byte list and points slot `at` at it. Empty values stay NULL
// pointers, as the spec requires for optional fields.
void set_blob(Builder& b, uint32_t at, const uint8_t* data, uint32_t len, bool text) {
    if (len == 0 || b.overflow) return;
    uint32_t count = len + (text ? 1 : 0);
    uint32_t words = (count + 7) / 8;
    uint32_t target = alloc_words(b, words);
    if (b.overflow) return;
    memcpy(b.seg + 8ull * target, data, len);  // NUL terminator already zeroed
    int32_t offset = int32_t(target) - int32_t(at) - 1;
    uint64_t v = uint64_t(uint32_t(offset) << 2 | 1u) | (uint64_t((count << 3) | 2u) << 32);
    wr64(b.seg + 8ull * at, v);
}

// Lays out: [stream header][root ptr][StratumMessage][payload struct].
// Returns the payload struct's first word, its data bytes and pointer base.
bool begin_message(Builder& b, uint8_t* out, size_t cap, uint16_t tag, uint16_t dw, uint16_t pw,
                   uint8_t** data, uint32_t* ptr_base) {
    if (cap < 8 + 8 * 3) return false;
    b.seg = out + 8;
    b.cap_words = uint32_t((cap - 8) / 8);
    b.used = 0;
    b.overflow = false;
    uint32_t root = alloc_words(b, 1);
    uint32_t msg = alloc_words(b, 2);
    set_struct_ptr(b, root, msg, 1, 1);
    wr16(b.seg + 8ull * msg, tag);
    uint32_t body = alloc_words(b, uint32_t(dw) + pw);
    if (b.overflow) return false;
    set_struct_ptr(b, msg + 1, body, dw, pw);
    *data = b.seg + 8ull * body;
    *ptr_base = body + dw;
    return true;
}

size_t finish_message(Builder& b, uint8_t* out) {
    if (b.overflow) return 0;
    wr32(out, 0);           // segment count - 1
    wr32(out + 4, b.used);  // segment 0 size in words
    return 8 + 8 * size_t(b.used);
}

}  // namespace

const char* decode_result_str(DecodeResult r) {
    switch (r) {
        case DECODE_OK: return "ok";
        case DECODE_TRUNCATED: return "truncated";
        case DECODE_BAD_SEGMENTS: return "bad-segments";
        case DECODE_BAD_POINTER: return "bad-pointer";
        case DECODE_BAD_FIELD: return "bad-field";
        case DECODE_UNKNOWN_TYPE: return "unknown-type";
        case DECODE_UNEXPECTED: return "unexpected-type";
    }
    return "?";
}

DecodeResult decode_message(const uint8_t* frame, size_t len, Message* out) {
    memset(out, 0, sizeof(*out));
    out->type = 0xFFFF;
    if (len < 8) return DECODE_TRUNCATED;
    if (rd32(frame) != 0) return DECODE_BAD_SEGMENTS;  // segment count - 1 must be 0
    uint32_t words = rd32(frame + 4);
    if (uint64_t(words) * 8 > len - 8) return DECODE_TRUNCATED;
    Segment seg;
    seg.base = frame + 8;
    seg.words = words;
    if (words == 0) return DECODE_TRUNCATED;

    StructRef root;
    if (!read_struct(seg, 0, &root) || root.data == 0) return DECODE_BAD_POINTER;
    uint16_t tag = f16(root, 0);
    out->type = tag;
    if (root.ptr_count < 1) return DECODE_BAD_POINTER;
    StructRef body;
    if (!read_struct(seg, root.ptr_word, &body)) return DECODE_BAD_POINTER;

    switch (tag) {
        case MSG_REGISTER_RESPONSE: return decode_register_response(seg, body, &out->register_response);
        case MSG_MINING_JOB: return decode_mining_job(seg, body, &out->mining_job);
        case MSG_SHARE_RESPONSE: return decode_share_response(seg, body, &out->share_response);
        case MSG_SET_TARGET: return decode_set_target(seg, body, &out->set_target);
        case MSG_REGISTER_REQUEST:
        case MSG_SUBMIT_SHARE: return DECODE_UNEXPECTED;
        default: return DECODE_UNKNOWN_TYPE;
    }
}

size_t encode_register_request(uint8_t* out, size_t cap, const char* user_identity, const char* user_agent,
                               uint64_t nominal_hash_rate) {
    Builder b;
    uint8_t* data;
    uint32_t ptrs;
    if (!begin_message(b, out, cap, MSG_REGISTER_REQUEST, 1, 2, &data, &ptrs)) return 0;
    wr64(data, nominal_hash_rate);
    // BIP B.1 bounds: identity 0..64 bytes (servers reject longer ones since
    // v0.2.0), agent 0..128 bytes. Cut on a UTF-8 character boundary.
    size_t id_len = utf8_prefix(user_identity, 64);
    size_t ua_len = utf8_prefix(user_agent, 128);
    set_blob(b, ptrs + 0, reinterpret_cast<const uint8_t*>(user_identity), uint32_t(id_len), true);
    set_blob(b, ptrs + 1, reinterpret_cast<const uint8_t*>(user_agent), uint32_t(ua_len), true);
    return finish_message(b, out);
}

size_t encode_submit_share(uint8_t* out, size_t cap, const SubmitShareFields& f) {
    Builder b;
    uint8_t* data;
    uint32_t ptrs;
    if (!begin_message(b, out, cap, MSG_SUBMIT_SHARE, 3, 3, &data, &ptrs)) return 0;
    data[0] = f.share_id;
    data[1] = f.target_id;
    wr16(data + 2, f.miner_vout_count);
    wr32(data + 4, f.job_id);
    wr32(data + 8, f.nonce);
    wr32(data + 12, f.ntime);
    wr32(data + 16, f.version);
    wr32(data + 20, f.coinbase_weight_need);
    set_blob(b, ptrs + 0, f.miner_extranonce, f.miner_extranonce_len, false);
    set_blob(b, ptrs + 1, f.miner_graffiti, f.miner_graffiti_len, false);
    set_blob(b, ptrs + 2, f.miner_vouts, f.miner_vouts_len, false);
    return finish_message(b, out);
}

// ---- FrameReader ----------------------------------------------------------

bool FrameReader::append(const uint8_t* data, size_t n) {
    if (n > space()) return false;
    memcpy(buf_ + len_, data, n);
    len_ += n;
    return true;
}

int FrameReader::next(const uint8_t** frame, uint32_t* len) const {
    if (len_ < 8) return FRAME_NEED_MORE;
    // Validate the stream header before accepting any of Segment 0.
    uint32_t words = rd32(buf_ + 4);
    if (rd32(buf_) != 0 || words == 0 || words > (MAX_FRAME_SIZE - 8) / 8) return FRAME_BAD_HEADER;
    size_t l = 8 + 8 * size_t(words);
    if (l > cap_) return FRAME_TOO_BIG;
    if (len_ < l) return FRAME_NEED_MORE;
    *frame = buf_;
    *len = uint32_t(l);
    return FRAME_READY;
}

void FrameReader::consume() {
    if (len_ < 8) return;
    size_t l = 8 + 8 * size_t(rd32(buf_ + 4));
    if (l > len_) return;
    memmove(buf_, buf_ + l, len_ - l);
    len_ -= l;
}

}  // namespace slc
