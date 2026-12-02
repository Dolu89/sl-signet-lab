// SPDX-License-Identifier: MIT
//
// slc — portable Stratum Local *client* library.
//
// Implements the miner side of the Stratum Local protocol
// (https://github.com/mutatrum/stratum-local, spec/bip-stratum-local.md):
//   * hand-rolled, bounds-checked Cap'n Proto reader/writer for the six
//     StratumMessage variants (single segment, unpacked, 4-byte BE framing);
//   * coinbase / Merkle root / 80-byte header assembly from a MiningJob;
//   * share encoding, target and difficulty helpers;
//   * Bitcoin address -> scriptPubKey (bech32, bech32m, base58check).
//
// Design constraints (so the same files build for an ESP32 NerdMiner and a
// Linux CLI): C++11, no exceptions, no RTTI, no heap allocation, no
// platform headers. All decoded byte fields are views into the caller's
// receive buffer and stay valid only until that buffer is reused.

#ifndef SLC_H
#define SLC_H

#include <stddef.h>
#include <stdint.h>

// Largest coinbase suffix (everything after the extranonce, including all
// template outputs) a client accepts. Default templates are ~100 bytes.
#ifndef SLC_MAX_CB2
#define SLC_MAX_CB2 4096
#endif

#ifndef SLC_MAX_MERKLE
#define SLC_MAX_MERKLE 16
#endif

#define SLC_VERSION "0.1.0"

namespace slc {

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------
struct Sha256 {
    uint32_t state[8];
    uint8_t buf[64];
    uint64_t total;
    uint32_t buflen;
};

void sha256_init(Sha256* c);
void sha256_update(Sha256* c, const uint8_t* data, size_t len);
void sha256_final(Sha256* c, uint8_t out[32]);
void sha256_transform(uint32_t state[8], const uint8_t block[64]);
void sha256d(const uint8_t* data, size_t len, uint8_t out[32]);

// Double SHA-256 of an 80-byte block header with a cached midstate:
// two compression rounds per nonce instead of three.
struct HeaderHasher {
    uint32_t midstate[8];
    uint8_t tail[64];
};
void header_hasher_init(HeaderHasher* h, const uint8_t header[80]);
// out = SHA256d(header with `nonce` at bytes 76..79), internal byte order.
void header_hasher_hash(const HeaderHasher* h, uint32_t nonce, uint8_t out[32]);

// ---------------------------------------------------------------------------
// Targets (256-bit little-endian, smaller = harder)
// ---------------------------------------------------------------------------
double difficulty_from_target(const uint8_t target_le[32]);
// Same formula applied to a hash: the share difficulty the hash achieves.
inline double difficulty_from_hash(const uint8_t hash_le[32]) { return difficulty_from_target(hash_le); }
void target_from_nbits(uint32_t nbits, uint8_t target_le[32]);
bool hash_meets_target(const uint8_t hash_le[32], const uint8_t target_le[32]);

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------
enum AddrNet {
    ADDR_INVALID = 0,
    ADDR_MAINNET = 1,  // bc1..., 1..., 3...
    ADDR_TESTNET = 2,  // tb1..., m.../n..., 2...   (testnet, testnet4, signet)
    ADDR_REGTEST = 3,  // bcrt1...
};
// Writes the scriptPubKey for `address` into `spk`. Returns its length, or 0
// if the address is invalid or does not fit. `net` may be NULL.
size_t address_to_script(const char* address, uint8_t* spk, size_t cap, AddrNet* net);

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------
enum MessageType {
    MSG_REGISTER_REQUEST = 0,
    MSG_REGISTER_RESPONSE = 1,
    MSG_MINING_JOB = 2,
    MSG_SUBMIT_SHARE = 3,
    MSG_SHARE_RESPONSE = 4,
    MSG_SET_TARGET = 5,
};

enum RegisterStatus { REG_ACCEPTED = 0, REG_UNAUTHORIZED = 1, REG_REJECTED = 2 };
enum ShareStatus { SHARE_ACCEPTED = 0, SHARE_STALE = 1, SHARE_REJECTED = 2 };

static const uint32_t MAX_FRAME_SIZE = 1u << 20;  // protocol ceiling (1 MiB)

// View into a received frame.
struct Blob {
    const uint8_t* data;
    uint32_t len;
};

struct RegisterResponse {
    uint16_t status;
    uint32_t network_magic;
    Blob server_identity;     // UTF-8, not NUL-terminated
    Blob server_agent;
    Blob session_extranonce;  // 1..8 bytes when accepted
    Blob reject_reason;
};

struct MiningJob {
    uint32_t job_id;
    uint32_t version_rolling_mask;
    uint32_t coinbase_version;
    uint32_t coinbase_sequence;
    uint32_t coinbase_lock_time;
    Blob script_sig_head;
    Blob template_graffiti;
    Blob script_sig_tail;
    uint16_t template_vout_count;
    Blob template_vouts;
    Blob merkle_path;  // n x 32 bytes
    uint32_t version;
    Blob prev_hash;    // 32 bytes, consensus (internal) order
    uint32_t ntime;
    uint32_t nbits;
    uint32_t height;
    uint64_t total_sats;
    uint64_t unallocated_sats;
    uint16_t tx_count;
    uint32_t coinbase_weight_budget;
    uint8_t graffiti_budget;
    uint8_t script_sig_len;  // 0 = open mode, 2..100 = closed mode
};

struct ShareResponse {
    uint8_t share_id;
    uint32_t job_id;
    uint16_t status;
    bool block_found;
    Blob reason;
};

struct SetTarget {
    Blob target;  // 32 bytes LE
};

struct Message {
    uint16_t type;  // MessageType (other values: unknown, must be ignored)
    RegisterResponse register_response;
    MiningJob mining_job;
    ShareResponse share_response;
    SetTarget set_target;
};

enum DecodeResult {
    DECODE_OK = 0,
    DECODE_TRUNCATED,      // payload shorter than its segment table says
    DECODE_BAD_SEGMENTS,   // not a single-segment message
    DECODE_BAD_POINTER,    // out-of-bounds or unsupported pointer
    DECODE_BAD_FIELD,      // field violates a length bound of the spec
    DECODE_UNKNOWN_TYPE,   // union tag this client does not know (ignore it)
    DECODE_UNEXPECTED,     // a server-bound message type (client never receives it)
};

// Decodes one Cap'n Proto stream (the bytes after the 4-byte length prefix).
DecodeResult decode_message(const uint8_t* payload, size_t len, Message* out);
const char* decode_result_str(DecodeResult r);

// Encoders write a complete frame (4-byte big-endian length + payload) and
// return its size, or 0 if `cap` is too small.
size_t encode_register_request(uint8_t* out, size_t cap,
                               const char* user_identity, const char* user_agent,
                               uint64_t nominal_hash_rate);

struct SubmitShareFields {
    uint8_t share_id;
    uint32_t job_id;
    uint32_t nonce;
    uint32_t ntime;
    uint32_t version;
    const uint8_t* miner_extranonce;
    uint32_t miner_extranonce_len;
    const uint8_t* miner_graffiti;
    uint32_t miner_graffiti_len;
    uint16_t miner_vout_count;
    const uint8_t* miner_vouts;
    uint32_t miner_vouts_len;
    uint32_t coinbase_weight_need;
};
size_t encode_submit_share(uint8_t* out, size_t cap, const SubmitShareFields& f);

// Incremental frame splitter over a caller-provided buffer.
class FrameReader {
public:
    FrameReader(uint8_t* buffer, size_t capacity) : buf_(buffer), cap_(capacity), len_(0) {}
    // Free space the caller may fill through write_ptr()/commit().
    size_t space() const { return cap_ - len_; }
    uint8_t* write_ptr() { return buf_ + len_; }
    void commit(size_t n) { len_ += n; }
    // Copies bytes in; returns false if they do not fit.
    bool append(const uint8_t* data, size_t n);
    // 1: a frame is ready (payload/len set), 0: need more bytes,
    // -1: the next frame is larger than this buffer or the protocol allows.
    int next(const uint8_t** payload, uint32_t* len) const;
    // Drops the frame returned by the last successful next().
    void consume();
    void reset() { len_ = 0; }

private:
    uint8_t* buf_;
    size_t cap_;
    size_t len_;
};

// ---------------------------------------------------------------------------
// Work: everything needed to hash a MiningJob and submit shares for it
// ---------------------------------------------------------------------------
struct MinerConfig {
    uint8_t payout_script[64];   // scriptPubKey claiming unallocatedSats
    uint8_t payout_script_len;   // 0: no address configured
    uint8_t graffiti[32];        // optional coinbase tag (open mode only)
    uint8_t graffiti_len;
};

enum PrepareResult {
    PREPARE_OK = 0,
    PREPARE_BAD_JOB,             // malformed outputs or reward invariant violated
    PREPARE_NEEDS_PAYOUT,        // job leaves sats for the miner but no address is set
    PREPARE_TOO_BIG,             // coinbase larger than SLC_MAX_CB2 / merkle path too deep
    PREPARE_SCRIPTSIG,           // scriptSig cannot fit the 2..100 byte consensus bounds
    PREPARE_WEIGHT,              // our additions exceed coinbaseWeightBudget
};
const char* prepare_result_str(PrepareResult r);

struct Work {
    uint32_t job_id;
    uint32_t version;
    uint32_t ntime;
    uint32_t nbits;
    uint32_t height;
    uint8_t prev_hash[32];
    uint8_t merkle[SLC_MAX_MERKLE][32];
    uint8_t merkle_count;
    uint8_t network_target[32];
    // Coinbase = cb1 || extranonce2 || cb2
    uint8_t cb1[128];
    uint16_t cb1_len;
    uint8_t cb2[SLC_MAX_CB2];
    uint16_t cb2_len;
    uint8_t en1[8];          // sessionExtranonce
    uint8_t en1_len;
    uint8_t en2_len;         // rolling counter width (4 in open mode)
    uint8_t graffiti[32];
    uint8_t graffiti_len;
    uint8_t miner_vouts[80];
    uint8_t miner_vouts_len;
    uint16_t miner_vout_count;
    uint64_t payout_sats;    // sats this miner claims (0: server-managed payouts)
    uint64_t total_sats;
    uint32_t coinbase_weight_need;
};

// Validates `job` (reward invariant, budgets, scriptSig bounds) and prepares
// the coinbase pieces. `session_extranonce` comes from RegisterResponse.
PrepareResult prepare_work(const MiningJob& job, const uint8_t* session_extranonce,
                           size_t session_extranonce_len, const MinerConfig& cfg, Work* w);

// Builds the 80-byte header for extranonce2 value `en2` (nonce field = 0).
void work_header(const Work& w, uint64_t en2, uint8_t header[80]);

// Encodes the SubmitShare frame for a solved (en2, nonce). Returns frame size or 0.
size_t work_encode_share(const Work& w, uint64_t en2, uint32_t nonce, uint8_t share_id,
                         uint8_t* out, size_t cap);

// Helpers
void hex_encode(const uint8_t* data, size_t len, char* out);  // out needs 2*len+1
const char* share_status_str(uint16_t status);

}  // namespace slc

#endif  // SLC_H
