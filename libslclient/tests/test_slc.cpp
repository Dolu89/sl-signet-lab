// SPDX-License-Identifier: MIT
// Unit tests for libslclient against the normative wire test vectors of
// Stratum Local v0.2.0 (stratum-local/spec/bip-stratum-local/test-vectors.md),
// plus address vectors from BIP 173/350 and a decoder fuzz pass.
//
// Host build from the library folder (not part of the firmware: PlatformIO
// only compiles src/):
//   g++ -std=c++11 -O1 -fsanitize=address,undefined tests/test_slc.cpp src/*.cpp -o /tmp/test_slc
//   /tmp/test_slc

#include "../src/slc.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

static int g_failures = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

static std::vector<uint8_t> unhex(const std::string& s) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(uint8_t(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}

static std::string hex(const uint8_t* p, size_t n) {
    std::vector<char> buf(2 * n + 1);
    slc::hex_encode(p, n, buf.data());
    return std::string(buf.data());
}

static std::string blob_str(const slc::Blob& b) { return std::string(reinterpret_cast<const char*>(b.data), b.len); }

// --- Test vectors (v0.2.0 frames: bare Cap'n Proto streams, from test-vectors.md) ---
static const char* TV1 =
    "0000000009000000000000000100010000000000000000000000000001000200"
    "0088526a740000000500000032000000050000006a0000006178653031000000"
    "42697461786520556c74726100000000";
static const char* TV2 =
    "000000000b000000000000000100010001000000000000000000000001000400"
    "00000000f9beb4d90d0000003a0000000d000000320000000d00000022000000"
    "0000000000000000706f6f6c3031000072656164790000000102030400000000";
static const char* TV3 =
    "0000000024000000000000000100010002000000000000000000000008000600"
    "65000000e0ffff1f02000000ffffffff00000000010004000000002000f15365"
    "978a051740d10c00a04f9b1500000000a04f9b1500000000401f000020000000"
    "150000003a000000000000000000000000000000000000000d0000007a010000"
    "21000000020200003d000000020100000320a107534cff000000000000000000"
    "266a24aa21a9ed00000000000000000000000000000000000000000000000000"
    "0000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "bbbbbbbbbbbbbbbbab948491071265ad552351d0ad625745668da54b01720100"
    "0000000000000000";
static const char* TV4 =
    "000000000a000000000000000100010003000000000000000000000003000300"
    "5301000065000000785634120af1536500200020e80100000900000042000000"
    "000000000000000000000000000000000102030400000201";
static const char* TV5 =
    "0000000010000000000000000100010003000000000000000000000003000300"
    "5401010065000000795634120af1536500200020840200000900000042000000"
    "090000002a000000090000001201000001020304000002016178653031000000"
    "a04f9b15000000001976a9141111111111111111111111111111111111111111"
    "88ac000000000000";
static const char* TV6 =
    "0000000005000000000000000100010004000000000000000000000001000100"
    "54000000650000000000000000000000";
static const char* TV7 =
    "0000000009000000000000000100010005000000000000000000000001000100"
    "0100000000000000010000000201000000000000000000000000000000000000"
    "00000000000000000000000000000100";

// Decoded blobs are views into `buf`, so it must outlive the Message.
static bool decode_frame(const std::vector<uint8_t>& frame, slc::Message* m, slc::DecodeResult* r) {
    static uint8_t buf[2048];
    slc::FrameReader fr(buf, sizeof(buf));
    if (!fr.append(frame.data(), frame.size())) return false;
    const uint8_t* payload;
    uint32_t len;
    if (fr.next(&payload, &len) != slc::FRAME_READY) return false;
    *r = slc::decode_message(payload, len, m);
    return true;
}

static void test_sha256() {
    uint8_t out[32];
    slc::sha256d(reinterpret_cast<const uint8_t*>("hello"), 5, out);
    // SHA256d("hello")
    CHECK(hex(out, 32) == "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50");
    slc::Sha256 c;
    slc::sha256_init(&c);
    slc::sha256_update(&c, reinterpret_cast<const uint8_t*>("abc"), 3);
    slc::sha256_final(&c, out);
    CHECK(hex(out, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    // 1,000,000 x 'a' across odd-sized chunks
    slc::sha256_init(&c);
    std::vector<uint8_t> chunk(997, 'a');
    size_t left = 1000000;
    while (left) {
        size_t n = left < chunk.size() ? left : chunk.size();
        slc::sha256_update(&c, chunk.data(), n);
        left -= n;
    }
    slc::sha256_final(&c, out);
    CHECK(hex(out, 32) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

static void test_encoders() {
    uint8_t out[512];
    size_t n = slc::encode_register_request(out, sizeof(out), "axe01", "Bitaxe Ultra", 500000000000ull);
    CHECK(hex(out, n) == TV1);

    std::vector<uint8_t> en = unhex("0102030400000201");
    slc::SubmitShareFields f;
    std::memset(&f, 0, sizeof(f));
    f.share_id = 0x53;
    f.target_id = 1;
    f.job_id = 0x65;
    f.nonce = 0x12345678;
    f.ntime = 0x6553f10a;
    f.version = 0x20002000;
    f.miner_extranonce = en.data();
    f.miner_extranonce_len = uint32_t(en.size());
    f.coinbase_weight_need = 488;
    n = slc::encode_submit_share(out, sizeof(out), f);
    CHECK(hex(out, n) == TV4);

    // Too-small buffers must fail cleanly.
    CHECK(slc::encode_submit_share(out, 40, f) == 0);
    CHECK(slc::encode_submit_share(out, 87, f) == 0);
    CHECK(slc::encode_submit_share(out, 88, f) == 88);
    CHECK(slc::encode_register_request(out, 30, "axe01", "Bitaxe Ultra", 1) == 0);
}

// userIdentity is capped at 64 bytes (v0.2.0 servers reject longer ones),
// without splitting a UTF-8 character.
static uint32_t encoded_identity_len(const std::string& identity) {
    uint8_t out[512];
    size_t n = slc::encode_register_request(out, sizeof(out), identity.c_str(), "x", 1);
    if (n < 48) return 0xFFFFFFFF;
    uint64_t p = 0;
    for (int i = 7; i >= 0; --i) p = (p << 8) | out[40 + i];  // word 5: userIdentity pointer
    return uint32_t(p >> 35) - 1;                             // element count minus the NUL
}

static void test_identity_bounds() {
    CHECK(encoded_identity_len(std::string(64, 'a')) == 64);
    CHECK(encoded_identity_len(std::string(65, 'a')) == 64);
    CHECK(encoded_identity_len(std::string(63, 'a') + "\xc3\xa9") == 63);  // U+00E9 straddles byte 64
    CHECK(encoded_identity_len(std::string(62, 'a') + "\xc3\xa9") == 64);
}

static void test_decoders() {
    slc::Message m;
    slc::DecodeResult r;

    CHECK(decode_frame(unhex(TV2), &m, &r));
    CHECK(r == slc::DECODE_OK && m.type == slc::MSG_REGISTER_RESPONSE);
    CHECK(m.register_response.status == slc::REG_ACCEPTED);
    CHECK(m.register_response.network_magic == 0xD9B4BEF9);
    CHECK(blob_str(m.register_response.server_identity) == "pool01");
    CHECK(blob_str(m.register_response.server_agent) == "ready");
    CHECK(hex(m.register_response.session_extranonce.data, m.register_response.session_extranonce.len) == "01020304");
    CHECK(m.register_response.reject_reason.len == 0);

    CHECK(decode_frame(unhex(TV3), &m, &r));
    CHECK(r == slc::DECODE_OK && m.type == slc::MSG_MINING_JOB);
    const slc::MiningJob& j = m.mining_job;
    CHECK(j.job_id == 0x65);
    CHECK(j.version_rolling_mask == 0x1fffffe0);
    CHECK(j.coinbase_version == 2 && j.coinbase_sequence == 0xffffffff && j.coinbase_lock_time == 0);
    CHECK(j.template_vout_count == 1 && j.tx_count == 4);
    CHECK(j.version == 0x20000000 && j.ntime == 0x6553f100 && j.nbits == 0x17058a97);
    CHECK(j.height == 840000);
    CHECK(j.total_sats == 362500000 && j.unallocated_sats == 362500000);
    CHECK(j.coinbase_weight_budget == 8000 && j.graffiti_budget == 32 && j.script_sig_len == 0);
    CHECK(hex(j.script_sig_head.data, j.script_sig_head.len) == "0320a107534cff");
    CHECK(j.template_graffiti.len == 0 && j.script_sig_tail.len == 0);
    CHECK(j.template_vouts.len == 47 && j.merkle_path.len == 64 && j.prev_hash.len == 32);

    CHECK(decode_frame(unhex(TV6), &m, &r));
    CHECK(r == slc::DECODE_OK && m.type == slc::MSG_SHARE_RESPONSE);
    CHECK(m.share_response.share_id == 0x54 && m.share_response.job_id == 0x65);
    CHECK(m.share_response.status == slc::SHARE_ACCEPTED && !m.share_response.block_found);
    CHECK(m.share_response.reason.len == 0);

    CHECK(decode_frame(unhex(TV7), &m, &r));
    CHECK(r == slc::DECODE_OK && m.type == slc::MSG_SET_TARGET);
    CHECK(m.set_target.target_id == 1);
    CHECK(m.set_target.target.len == 32);
    // TV7 target = 2^240 (byte 30 = 0x01): difficulty 0xffff / 2^32.
    CHECK(m.set_target.target.data[30] == 0x01);
    double d = slc::difficulty_from_target(m.set_target.target.data);
    CHECK(d > 1.5258e-5 && d < 1.5259e-5);

    // Server-bound messages are flagged, not misparsed.
    CHECK(decode_frame(unhex(TV1), &m, &r));
    CHECK(r == slc::DECODE_UNEXPECTED);
    CHECK(decode_frame(unhex(TV5), &m, &r));
    CHECK(r == slc::DECODE_UNEXPECTED);
}

static void test_work_vectors() {
    slc::Message m;
    slc::DecodeResult r;
    CHECK(decode_frame(unhex(TV3), &m, &r) && r == slc::DECODE_OK);
    const std::vector<uint8_t> en1 = unhex("01020304");
    const uint64_t en2 = 0x01020000;  // bytes 00 00 02 01 (little-endian counter)

    // 8.2 Miner-managed payout: P2PKH 76a914 11..11 88ac + graffiti "axe01".
    slc::MinerConfig cfg;
    std::memset(&cfg, 0, sizeof(cfg));
    std::vector<uint8_t> spk = unhex("76a914111111111111111111111111111111111111111188ac");
    std::memcpy(cfg.payout_script, spk.data(), spk.size());
    cfg.payout_script_len = uint8_t(spk.size());
    std::memcpy(cfg.graffiti, "axe01", 5);
    cfg.graffiti_len = 5;

    static slc::Work w;
    CHECK(slc::prepare_work(m.mining_job, en1.data(), en1.size(), cfg, &w) == slc::PREPARE_OK);
    std::vector<uint8_t> coinbase(w.cb1, w.cb1 + w.cb1_len);
    coinbase.insert(coinbase.end(), {0x00, 0x00, 0x02, 0x01});
    coinbase.insert(coinbase.end(), w.cb2, w.cb2 + w.cb2_len);
    CHECK(hex(coinbase.data(), coinbase.size()) ==
          "0200000001000000000000000000000000000000000000000000000000000000"
          "0000000000ffffffff140320a107534cff01020304000002016178653031ffff"
          "ffff02a04f9b15000000001976a9141111111111111111111111111111111111"
          "11111188ac0000000000000000266a24aa21a9ed000000000000000000000000"
          "000000000000000000000000000000000000000000000000");
    CHECK(w.coinbase_weight_need == 644);
    CHECK(w.payout_sats == 362500000);

    // TV8 shares roll version to 0x20002000 and ntime to 0x6553f10a.
    w.version = 0x20002000;
    w.ntime = 0x6553f10a;
    uint8_t header[80];
    slc::work_header(w, en2, header);
    header[76] = 0x79;
    header[77] = 0x56;
    header[78] = 0x34;
    header[79] = 0x12;
    CHECK(hex(header, 80) ==
          "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000"
          "00000000a762197af5d22068056fcd2d885d3d57d9785c22d8a79808b357a463"
          "1b5037240af15365978a051779563412");
    uint8_t h1[32], h2[32];
    slc::sha256d(header, 80, h1);
    CHECK(hex(h1, 32) == "20f9a0a5664ccc83d9498be69d46c1d4cc2235c43dff5541194156eab6e270fb");
    slc::HeaderHasher hh;
    slc::header_hasher_init(&hh, header);
    slc::header_hasher_hash(&hh, 0x12345679, h2);
    CHECK(std::memcmp(h1, h2, 32) == 0);

    uint8_t out[512];
    size_t n = slc::work_encode_share(w, en2, 0x12345679, 0x54, 1, out, sizeof(out));
    CHECK(hex(out, n) == TV5);

    // 8.1 Server-managed payout: no minerVouts, no graffiti.
    slc::MiningJob job = m.mining_job;
    job.total_sats = 0;
    job.unallocated_sats = 0;
    slc::MinerConfig none;
    std::memset(&none, 0, sizeof(none));
    CHECK(slc::prepare_work(job, en1.data(), en1.size(), none, &w) == slc::PREPARE_OK);
    CHECK(w.miner_vout_count == 0 && w.payout_sats == 0 && w.coinbase_weight_need == 488);
    coinbase.assign(w.cb1, w.cb1 + w.cb1_len);
    coinbase.insert(coinbase.end(), {0x00, 0x00, 0x02, 0x01});
    coinbase.insert(coinbase.end(), w.cb2, w.cb2 + w.cb2_len);
    CHECK(hex(coinbase.data(), coinbase.size()) ==
          "0200000001000000000000000000000000000000000000000000000000000000"
          "0000000000ffffffff0f0320a107534cff0102030400000201ffffffff010000"
          "000000000000266a24aa21a9ed00000000000000000000000000000000000000"
          "0000000000000000000000000000000000");
    w.version = 0x20002000;
    w.ntime = 0x6553f10a;
    slc::work_header(w, en2, header);
    header[76] = 0x78;
    header[77] = 0x56;
    header[78] = 0x34;
    header[79] = 0x12;
    CHECK(hex(header, 80) ==
          "00200020ab948491071265ad552351d0ad625745668da54b0172010000000000"
          "0000000097f120af58e61316b0c35cabb85602319693e0d0d1bd8d4d6c903068"
          "884bda0d0af15365978a051778563412");
    slc::sha256d(header, 80, h1);
    CHECK(hex(h1, 32) == "e769ea5d9145517d97eb0d2747babba246c67c3e13c1b3d60a10862d2bb588fb");
    n = slc::work_encode_share(w, en2, 0x12345678, 0x53, 1, out, sizeof(out));
    CHECK(hex(out, n) == TV4);

    // Unallocated sats without an address must refuse to mine.
    CHECK(slc::prepare_work(m.mining_job, en1.data(), en1.size(), none, &w) == slc::PREPARE_NEEDS_PAYOUT);

    // Reward invariant violation must refuse to mine.
    job = m.mining_job;
    job.total_sats += 1;
    CHECK(slc::prepare_work(job, en1.data(), en1.size(), cfg, &w) == slc::PREPARE_BAD_JOB);

    // Weight budget (BIP 4.3): additions of exactly the budget fit; one WU
    // less refuses the job instead of dropping the graffiti to make it fit.
    job = m.mining_job;
    job.coinbase_weight_budget = (8 + 5 + 34) * 4;
    CHECK(slc::prepare_work(job, en1.data(), en1.size(), cfg, &w) == slc::PREPARE_OK && w.graffiti_len == 5);
    job.coinbase_weight_budget = (8 + 5 + 34) * 4 - 1;
    CHECK(slc::prepare_work(job, en1.data(), en1.size(), cfg, &w) == slc::PREPARE_WEIGHT);
    job.coinbase_weight_budget = (8 + 34) * 4;
    CHECK(slc::prepare_work(job, en1.data(), en1.size(), cfg, &w) == slc::PREPARE_WEIGHT);
}

// BIP B.1: a MiningJob whose merklePath does not have ceil(log2(txCount))
// branches is rejected (TV3 has 2 branches).
static void test_merkle_path_consistency() {
    std::vector<uint8_t> f = unhex(TV3);
    const size_t tx_count_at = 8 * 6 + 6;  // word 6 = MiningJob data word 2, bytes 6..7
    CHECK(f[tx_count_at] == 4 && f[tx_count_at + 1] == 0);
    const struct {
        uint16_t tx_count;
        slc::DecodeResult want;
    } cases[] = {{4, slc::DECODE_OK},        {3, slc::DECODE_OK},        {5, slc::DECODE_BAD_FIELD},
                 {2, slc::DECODE_BAD_FIELD}, {1, slc::DECODE_BAD_FIELD}, {0, slc::DECODE_BAD_FIELD}};
    for (const auto& c : cases) {
        f[tx_count_at] = uint8_t(c.tx_count);
        f[tx_count_at + 1] = uint8_t(c.tx_count >> 8);
        slc::Message m;
        CHECK(slc::decode_message(f.data(), f.size(), &m) == c.want);
    }
}

static void test_network_magic() {
    CHECK(slc::network_from_magic(slc::MAGIC_MAINNET) == slc::ADDR_MAINNET);
    CHECK(slc::network_from_magic(slc::MAGIC_REGTEST) == slc::ADDR_REGTEST);
    CHECK(slc::network_from_magic(slc::MAGIC_TESTNET3) == slc::ADDR_TESTNET);
    CHECK(slc::network_from_magic(slc::MAGIC_TESTNET4) == slc::ADDR_TESTNET);
    CHECK(slc::network_from_magic(slc::MAGIC_TESTNET5) == slc::ADDR_TESTNET);
    CHECK(slc::network_from_magic(slc::MAGIC_SIGNET) == slc::ADDR_TESTNET);
    CHECK(slc::network_from_magic(0xBD6FD254) == slc::ADDR_TESTNET);  // lab signet (challenge 51)
    CHECK(std::string(slc::network_name(slc::MAGIC_TESTNET5)) == "testnet5");
    CHECK(std::string(slc::network_name(0xBD6FD254)) == "unknown");
    // Wire bytes F9 BE B4 D9 and "FIVE" (BIP 95) read as UInt32 LE.
    const uint8_t mainnet[4] = {0xF9, 0xBE, 0xB4, 0xD9};
    const uint8_t five[4] = {'F', 'I', 'V', 'E'};
    CHECK((mainnet[0] | mainnet[1] << 8 | mainnet[2] << 16 | uint32_t(mainnet[3]) << 24) == slc::MAGIC_MAINNET);
    CHECK((five[0] | five[1] << 8 | five[2] << 16 | uint32_t(five[3]) << 24) == slc::MAGIC_TESTNET5);
}

static void test_targets() {
    uint8_t t[32];
    slc::target_from_nbits(0x1d00ffff, t);
    double d = slc::difficulty_from_target(t);
    CHECK(d > 0.9999 && d < 1.0001);
    slc::target_from_nbits(0x1e0377ae, t);  // signet powLimit
    d = slc::difficulty_from_target(t);
    CHECK(d > 0.0011264 && d < 0.0011266);
    uint8_t h[32];
    std::memcpy(h, t, 32);
    CHECK(slc::hash_meets_target(h, t));
    h[0] = uint8_t(h[0] + 1);
    CHECK(!slc::hash_meets_target(h, t) || t[0] == 0xff);
    std::memset(h, 0, 32);
    CHECK(slc::hash_meets_target(h, t));
}

static void test_addresses() {
    struct Case {
        const char* addr;
        const char* spk;
        slc::AddrNet net;
    } cases[] = {
        {"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6",
         slc::ADDR_MAINNET},
        {"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
         "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262", slc::ADDR_TESTNET},
        {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
         "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", slc::ADDR_MAINNET},
        {"1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac",
         slc::ADDR_MAINNET},
        {"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87", slc::ADDR_MAINNET},
        // From the lab signet wallet (bitcoin-cli getaddressinfo).
        {"tb1q926s020s7nl8nv47vk5tgrfr3ckt8ja2um2k7z", "00142ab507a9f0f4fe79b2be65a8b40d238e2cb3cbaa",
         slc::ADDR_TESTNET},
    };
    for (const Case& c : cases) {
        uint8_t spk[64];
        slc::AddrNet net;
        size_t n = slc::address_to_script(c.addr, spk, sizeof(spk), &net);
        CHECK(n > 0);
        if (hex(spk, n) != c.spk) std::fprintf(stderr, "  address %s -> %s\n", c.addr, hex(spk, n).c_str());
        CHECK(hex(spk, n) == c.spk);
        CHECK(net == c.net);
    }
    const char* bad[] = {
        "tb1q926s020s7nl8nv47vk5tgrfr3ckt8ja2um2k7y",          // checksum
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  // bech32 for v1 (BIP350 invalid)
        "BC1QW508d6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",          // mixed case
        "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3",                  // base58 checksum
        "xyz1qqqqqqqqqqqqqqqq",                                // unknown hrp
        "",
    };
    for (const char* a : bad) {
        uint8_t spk[64];
        CHECK(slc::address_to_script(a, spk, sizeof(spk), nullptr) == 0);
    }
}

static void test_frame_reader() {
    std::vector<uint8_t> a = unhex(TV6), b = unhex(TV7);
    std::vector<uint8_t> stream(a);
    stream.insert(stream.end(), b.begin(), b.end());
    uint8_t buf[256];
    slc::FrameReader fr(buf, sizeof(buf));
    const uint8_t* p;
    uint32_t len;
    // Feed one byte at a time: frames must only appear when complete.
    int frames = 0;
    for (uint8_t byte : stream) {
        CHECK(fr.append(&byte, 1));
        while (fr.next(&p, &len) == 1) {
            slc::Message m;
            CHECK(slc::decode_message(p, len, &m) == slc::DECODE_OK);
            CHECK(m.type == (frames == 0 ? slc::MSG_SHARE_RESPONSE : slc::MSG_SET_TARGET));
            fr.consume();
            ++frames;
        }
    }
    CHECK(frames == 2);

    // The 8-byte stream header is validated before any of Segment 0 arrives.
    struct {
        uint32_t seg_minus_1, words;
        int want;
    } headers[] = {
        {0, 5, slc::FRAME_NEED_MORE},       // valid, body pending
        {1, 5, slc::FRAME_BAD_HEADER},      // multi-segment
        {0, 0, slc::FRAME_BAD_HEADER},      // empty Segment 0
        {0, 131072, slc::FRAME_BAD_HEADER}, // L = 1 MiB + 8 > MAX_FRAME_SIZE
        {0, 131071, slc::FRAME_TOO_BIG},    // L = 1 MiB: legal, but over this RX_MAX
        {0, 31, slc::FRAME_NEED_MORE},      // L = 256 fits the buffer exactly
        {0, 32, slc::FRAME_TOO_BIG},        // L = 264
    };
    for (const auto& h : headers) {
        uint8_t hdr[8];
        for (int i = 0; i < 4; ++i) {
            hdr[i] = uint8_t(h.seg_minus_1 >> (8 * i));
            hdr[4 + i] = uint8_t(h.words >> (8 * i));
        }
        fr.reset();
        fr.append(hdr, 8);
        CHECK(fr.next(&p, &len) == h.want);
    }

    // A v0.1.0 frame (4-byte big-endian length prefix) is refused at once.
    std::vector<uint8_t> old = {0x00, 0x00, 0x00, 0x30};
    old.insert(old.end(), a.begin(), a.end());
    fr.reset();
    fr.append(old.data(), 8);
    CHECK(fr.next(&p, &len) == slc::FRAME_BAD_HEADER);
}

static void test_fuzz() {
    // Mutate valid frames and random buffers; the decoder must never read
    // out of bounds (run under -fsanitize=address,undefined).
    const char* seeds[] = {TV2, TV3, TV6, TV7};
    uint32_t rng = 12345;
    auto next = [&rng]() {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        return rng;
    };
    int decoded = 0;
    for (int round = 0; round < 200000; ++round) {
        std::vector<uint8_t> payload = unhex(seeds[round % 4]);
        int flips = 1 + int(next() % 4);
        for (int k = 0; k < flips; ++k) payload[next() % payload.size()] ^= uint8_t(1u << (next() % 8));
        if (next() % 8 == 0) payload.resize(next() % payload.size());
        // The same bytes through the stream splitter, in random chunks.
        static uint8_t rx[512];
        slc::FrameReader fr(rx, sizeof(rx));
        for (size_t off = 0; off < payload.size();) {
            size_t chunk = 1 + next() % 64;
            if (chunk > payload.size() - off) chunk = payload.size() - off;
            if (!fr.append(payload.data() + off, chunk)) break;
            off += chunk;
            const uint8_t* p;
            uint32_t len;
            int st;
            while ((st = fr.next(&p, &len)) == slc::FRAME_READY) {
                slc::Message mm;
                slc::decode_message(p, len, &mm);
                fr.consume();
            }
            if (st < 0) break;
        }
        slc::Message m;
        if (slc::decode_message(payload.data(), payload.size(), &m) == slc::DECODE_OK) {
            ++decoded;
            if (m.type == slc::MSG_MINING_JOB) {
                static slc::Work w;
                slc::MinerConfig cfg;
                std::memset(&cfg, 0, sizeof(cfg));
                cfg.payout_script_len = 22;
                uint8_t en1[1] = {7};
                if (slc::prepare_work(m.mining_job, en1, 1, cfg, &w) == slc::PREPARE_OK) {
                    uint8_t h[80];
                    slc::work_header(w, 1, h);
                }
            }
        }
    }
    std::printf("fuzz: %d mutated frames still decoded\n", decoded);
}

int main() {
    test_sha256();
    test_encoders();
    test_identity_bounds();
    test_decoders();
    test_work_vectors();
    test_merkle_path_consistency();
    test_targets();
    test_addresses();
    test_network_magic();
    test_frame_reader();
    test_fuzz();
    if (g_failures) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("all libslclient %s tests passed\n", SLC_VERSION);
    return 0;
}
