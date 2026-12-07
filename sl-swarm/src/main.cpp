// SPDX-License-Identifier: MIT
//
// sl-swarm: simulates N independent Stratum Local CPU miners.
//
// Every simulated miner opens its own TCP session, registers with its own
// worker name, receives its own sessionExtranonce, claims the unallocated
// block reward to its own payout address, and submits shares at a capped
// hashrate (NerdMiner-like by default). The protocol code is libslclient,
// the same library the NerdMiner firmware fork uses. Section numbers refer to
// the Stratum Local specification v0.2.0.

#include "slc.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef SLSWARM_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

namespace {

using Clock = std::chrono::steady_clock;

std::atomic<bool> g_stop{false};
std::mutex g_log_mutex;
bool g_verbose = false;

void logf(const char* fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    time_t now = time(nullptr);
    struct tm tm;
    gmtime_r(&now, &tm);
    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::printf("%02d:%02d:%02d %s\n", tm.tm_hour, tm.tm_min, tm.tm_sec, msg);
    std::fflush(stdout);
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------
struct Options {
    std::string host = "127.0.0.1";
    int port = 3332;
    int miners = 4;
    double hashrate = 50e3;  // per miner; 0 = unthrottled
    std::vector<std::string> addresses;
    std::string rpc_url;     // http://user:pass@host:port[/wallet/name]
    std::string name = "cpu";
    std::string graffiti;
    uint32_t magic = 0;
    bool check_magic = false;
    bool require_payout = false;
    int stats_interval = 15;
    int duration = 0;
    bool tls = false;          // stratum-local+tls://
    bool tls_insecure = false; // skip certificate verification (self-signed lab certs)
    std::string tls_ca;        // extra CA / pinned self-signed certificate
};

bool parse_rate(const std::string& s, double* out) {
    if (s.empty()) return false;
    char* end = nullptr;
    double v = std::strtod(s.c_str(), &end);
    if (end == s.c_str() || v < 0) return false;
    std::string suffix(end);
    for (char& c : suffix) c = char(std::tolower(static_cast<unsigned char>(c)));
    if (suffix.size() > 2 && suffix.compare(suffix.size() - 2, 2, "/s") == 0) suffix.resize(suffix.size() - 2);
    if (!suffix.empty() && suffix.back() == 'h') suffix.pop_back();
    if (suffix == "k") v *= 1e3;
    else if (suffix == "m") v *= 1e6;
    else if (suffix == "g") v *= 1e9;
    else if (!suffix.empty()) return false;
    *out = v;
    return true;
}

std::string fmt_rate(double h) {
    char buf[32];
    if (h >= 1e9) snprintf(buf, sizeof(buf), "%.2f GH/s", h / 1e9);
    else if (h >= 1e6) snprintf(buf, sizeof(buf), "%.2f MH/s", h / 1e6);
    else if (h >= 1e3) snprintf(buf, sizeof(buf), "%.1f kH/s", h / 1e3);
    else snprintf(buf, sizeof(buf), "%.0f H/s", h);
    return buf;
}

void usage() {
    std::printf(
        "usage: sl-swarm [options]\n"
        "  --url URL           stratum-local://host[:port] (default stratum-local://127.0.0.1:3332)\n"
        "                      or stratum-local+tls://host[:port] (default port 4332)\n"
        "  --tls-ca FILE       trust this CA or self-signed certificate (TLS URLs)\n"
        "  --tls-insecure      do not verify the server certificate (lab only)\n"
        "  --miners N          independent simulated miners (default 4)\n"
        "  --hashrate RATE     per-miner cap: 50k, 2M, ... ; 0 = as fast as the CPU allows (default 50k)\n"
        "  --address ADDR      payout address, repeatable (assigned round-robin)\n"
        "  --rpc URL           fetch one new address per miner from Bitcoin Core,\n"
        "                      e.g. http://user:pass@bitcoind:38332/wallet/lab\n"
        "  --name PREFIX       worker name prefix (default cpu -> cpu-01, cpu-02, ...)\n"
        "  --graffiti TEXT     coinbase tag added by each miner (open templates only)\n"
        "  --magic HEX         expected network magic, e.g. 0xBD6FD254 (exit on mismatch);\n"
        "                      without it, mainnet addresses only mine mainnet, test ones test networks\n"
        "  --require-payout    refuse jobs that leave nothing for our address\n"
        "  --stats SECONDS     stats interval (default 15)\n"
        "  --duration SECONDS  exit after this long (default: run until Ctrl-C)\n"
        "  -v, --verbose       log every share\n");
}

bool parse_args(int argc, char** argv, Options* o) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto value = [&](std::string* out) {
            size_t eq = a.find('=');
            if (eq != std::string::npos) {
                *out = a.substr(eq + 1);
                return true;
            }
            if (i + 1 >= argc) return false;
            *out = argv[++i];
            return true;
        };
        std::string key = a.substr(0, a.find('='));
        std::string v;
        if (key == "-h" || key == "--help") {
            usage();
            std::exit(0);
        } else if (key == "-v" || key == "--verbose") {
            g_verbose = true;
        } else if (key == "--require-payout") {
            o->require_payout = true;
        } else if (key == "--tls-insecure") {
            o->tls_insecure = true;
        } else if (!value(&v)) {
            std::fprintf(stderr, "missing value for %s\n", key.c_str());
            return false;
        } else if (key == "--url") {
            std::string u = v;
            const std::string plain = "stratum-local://", tls = "stratum-local+tls://";
            if (u.compare(0, plain.size(), plain) == 0) {
                u = u.substr(plain.size());
            } else if (u.compare(0, tls.size(), tls) == 0) {
                u = u.substr(tls.size());
                o->tls = true;
                o->port = 4332;
            } else if (u.find("://") != std::string::npos) {
                std::fprintf(stderr, "supported URLs: stratum-local:// and stratum-local+tls://\n");
                return false;
            }
            size_t at = u.find('@');
            if (at != std::string::npos) u = u.substr(at + 1);
            size_t slash = u.find('/');
            if (slash != std::string::npos) u.resize(slash);
            size_t colon = u.rfind(':');
            if (colon != std::string::npos) {
                o->port = std::atoi(u.c_str() + colon + 1);
                u.resize(colon);
            }
            o->host = u;
        } else if (key == "--miners") {
            o->miners = std::max(1, std::atoi(v.c_str()));
        } else if (key == "--hashrate") {
            if (!parse_rate(v, &o->hashrate)) {
                std::fprintf(stderr, "bad --hashrate %s\n", v.c_str());
                return false;
            }
        } else if (key == "--address") {
            o->addresses.push_back(v);
        } else if (key == "--rpc") {
            o->rpc_url = v;
        } else if (key == "--tls-ca") {
            o->tls_ca = v;
        } else if (key == "--name") {
            o->name = v;
        } else if (key == "--graffiti") {
            o->graffiti = v;
        } else if (key == "--magic") {
            o->magic = uint32_t(std::strtoul(v.c_str(), nullptr, 0));
            o->check_magic = true;
        } else if (key == "--stats") {
            o->stats_interval = std::max(1, std::atoi(v.c_str()));
        } else if (key == "--duration") {
            o->duration = std::max(0, std::atoi(v.c_str()));
        } else {
            std::fprintf(stderr, "unknown option %s\n", key.c_str());
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// TCP helpers
// ---------------------------------------------------------------------------
int tcp_connect(const std::string& host, int port, int timeout_ms) {
    struct addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    if (getaddrinfo(host.c_str(), port_str, &hints, &res) != 0) return -1;
    int fd = -1;
    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            struct pollfd p = {fd, POLLOUT, 0};
            rc = poll(&p, 1, timeout_ms) == 1 ? 0 : -1;
            int err = 0;
            socklen_t len = sizeof(err);
            if (rc == 0 && (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 || err != 0)) rc = -1;
        }
        if (rc == 0) {
            fcntl(fd, F_SETFL, flags);  // back to blocking writes
            int one = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#if defined(TCP_KEEPIDLE) && defined(TCP_KEEPINTVL) && defined(TCP_KEEPCNT)
            // Section 1.1 recommendation: probe after 60 s idle, 3 probes 10 s apart.
            int idle = 60, intvl = 10, cnt = 3;
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

bool send_all(int fd, const uint8_t* p, size_t n) {
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= size_t(w);
    }
    return true;
}

// ---------------------------------------------------------------------------
// Connection: plain TCP or TLS over the same blocking socket
// ---------------------------------------------------------------------------
#ifdef SLSWARM_TLS
SSL_CTX* g_tls_ctx = nullptr;

bool tls_init(const Options& o) {
    g_tls_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_tls_ctx) return false;
    SSL_CTX_set_min_proto_version(g_tls_ctx, TLS1_2_VERSION);
    if (o.tls_insecure) {
        SSL_CTX_set_verify(g_tls_ctx, SSL_VERIFY_NONE, nullptr);
        return true;
    }
    SSL_CTX_set_verify(g_tls_ctx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_default_verify_paths(g_tls_ctx);
    if (!o.tls_ca.empty() && SSL_CTX_load_verify_locations(g_tls_ctx, o.tls_ca.c_str(), nullptr) != 1) {
        std::fprintf(stderr, "cannot load --tls-ca %s\n", o.tls_ca.c_str());
        return false;
    }
    return true;
}
#endif

struct Conn {
    int fd = -1;
#ifdef SLSWARM_TLS
    SSL* ssl = nullptr;
#endif

    bool open(const Options& o, std::string* err) {
        fd = tcp_connect(o.host, o.port, 5000);
        if (fd < 0) {
            *err = "cannot connect";
            return false;
        }
        if (!o.tls) return true;
#ifdef SLSWARM_TLS
        ssl = SSL_new(g_tls_ctx);
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, o.host.c_str());
        if (!o.tls_insecure) SSL_set1_host(ssl, o.host.c_str());
        if (SSL_connect(ssl) != 1) {
            char buf[256];
            ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
            long vr = SSL_get_verify_result(ssl);
            *err = std::string("TLS handshake failed: ") + buf +
                   (vr != X509_V_OK ? std::string(" (") + X509_verify_cert_error_string(vr) + ")" : "");
            close();
            return false;
        }
        return true;
#else
        *err = "built without TLS support";
        close();
        return false;
#endif
    }

    // Data ready to read within timeout_ms? (TLS may already hold decrypted bytes.)
    int wait_readable(int timeout_ms) {
#ifdef SLSWARM_TLS
        if (ssl && SSL_pending(ssl) > 0) return 1;
#endif
        struct pollfd p = {fd, POLLIN, 0};
        return poll(&p, 1, timeout_ms);
    }

    ssize_t read(uint8_t* buf, size_t n) {
#ifdef SLSWARM_TLS
        if (ssl) return SSL_read(ssl, buf, int(n));
#endif
        return recv(fd, buf, n, 0);
    }

    bool write_all(const uint8_t* p, size_t n) {
#ifdef SLSWARM_TLS
        if (ssl) return SSL_write(ssl, p, int(n)) == int(n);
#endif
        return send_all(fd, p, n);
    }

    void close() {
#ifdef SLSWARM_TLS
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
#endif
        if (fd >= 0) ::close(fd);
        fd = -1;
    }
};

// ---------------------------------------------------------------------------
// Minimal Bitcoin Core JSON-RPC client (getnewaddress)
// ---------------------------------------------------------------------------
std::string base64(const std::string& in) {
    static const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int val = 0, bits = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        bits += 8;
        while (bits >= 0) {
            out.push_back(t[(val >> bits) & 0x3F]);
            bits -= 6;
        }
    }
    if (bits > -6) out.push_back(t[((val << 8) >> (bits + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

// POSTs one JSON-RPC call and returns the raw HTTP response body.
bool rpc_call(const std::string& url, const std::string& method, const std::string& params, std::string* body_out,
              std::string* err) {
    std::string u = url;
    const std::string scheme = "http://";
    if (u.compare(0, scheme.size(), scheme) != 0) {
        *err = "rpc url must start with http://";
        return false;
    }
    u = u.substr(scheme.size());
    std::string auth, path = "/";
    size_t at = u.find('@');
    if (at != std::string::npos) {
        auth = u.substr(0, at);
        u = u.substr(at + 1);
    }
    size_t slash = u.find('/');
    if (slash != std::string::npos) {
        path = u.substr(slash);
        u.resize(slash);
    }
    int port = 8332;
    size_t colon = u.rfind(':');
    if (colon != std::string::npos) {
        port = std::atoi(u.c_str() + colon + 1);
        u.resize(colon);
    }
    int fd = tcp_connect(u, port, 5000);
    if (fd < 0) {
        *err = "cannot connect to " + u;
        return false;
    }
    std::string body = "{\"jsonrpc\":\"1.0\",\"id\":\"sl-swarm\",\"method\":\"" + method + "\",\"params\":" + params + "}";
    std::string req = "POST " + path + " HTTP/1.1\r\nHost: " + u + "\r\nContent-Type: application/json\r\n";
    if (!auth.empty()) req += "Authorization: Basic " + base64(auth) + "\r\n";
    req += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    if (!send_all(fd, reinterpret_cast<const uint8_t*>(req.data()), req.size())) {
        close(fd);
        *err = "send failed";
        return false;
    }
    std::string resp;
    char buf[4096];
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 5000) != 1) break;
        ssize_t r = recv(fd, buf, sizeof(buf), 0);
        if (r <= 0) break;
        resp.append(buf, size_t(r));
    }
    close(fd);
    size_t hdr = resp.find("\r\n\r\n");
    *body_out = hdr == std::string::npos ? resp : resp.substr(hdr + 4);
    return true;
}

std::string rpc_error(const std::string& body) {
    size_t e = body.find("\"message\":\"");
    if (e == std::string::npos) return body.substr(0, 120);
    return body.substr(e + 11, body.find('"', e + 11) - e - 11);
}

// Address for a miner label: reuse the wallet's existing one so a miner keeps
// its identity across restarts, otherwise ask for a new one.
bool rpc_address_for_label(const std::string& url, const std::string& label, std::string* address,
                           std::string* err) {
    std::string body;
    if (!rpc_call(url, "getaddressesbylabel", "[\"" + label + "\"]", &body, err)) return false;
    size_t k = body.find("\"result\":{\"");
    if (k != std::string::npos) {
        k += 11;
        *address = body.substr(k, body.find('"', k) - k);
        return true;
    }
    // Unknown label (RPC error -11) is the normal first-run case.
    if (body.find("\"code\":-11") == std::string::npos) {
        *err = rpc_error(body);
        return false;
    }
    if (!rpc_call(url, "getnewaddress", "[\"" + label + "\",\"bech32\"]", &body, err)) return false;
    k = body.find("\"result\":\"");
    if (k == std::string::npos) {
        *err = rpc_error(body);
        return false;
    }
    k += 10;
    *address = body.substr(k, body.find('"', k) - k);
    return true;
}

// ---------------------------------------------------------------------------
// One simulated miner
// ---------------------------------------------------------------------------
struct Stats {
    std::atomic<uint64_t> hashes{0};
    std::atomic<uint32_t> accepted{0}, stale{0}, rejected{0}, blocks{0};
    std::atomic<double> share_diff{0.0};
    std::atomic<bool> online{false};
    std::atomic<bool> denied{false};  // registration unauthorized: miner stopped
};

// Server-provided text for the log: at most 128 bytes, control characters masked.
std::string server_text(const slc::Blob& b) {
    std::string s(reinterpret_cast<const char*>(b.data), std::min<size_t>(b.len, 128));
    for (char& c : s)
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f) c = '?';
    return s;
}

struct PendingShare {
    bool used = false;
    double difficulty = 0;
    uint32_t height = 0;
};

class Miner {
public:
    Miner(const Options& opt, int index, const std::string& address) : opt_(opt), address_(address) {
        char name[64];
        snprintf(name, sizeof(name), "%s-%02d", opt.name.c_str(), index + 1);
        name_ = name;
        std::memset(&cfg_, 0, sizeof(cfg_));
        cfg_.payout_script_len = uint8_t(
            slc::address_to_script(address_.c_str(), cfg_.payout_script, sizeof(cfg_.payout_script), &addr_net_));
        size_t g = std::min<size_t>(opt.graffiti.size(), sizeof(cfg_.graffiti));
        std::memcpy(cfg_.graffiti, opt.graffiti.data(), g);
        cfg_.graffiti_len = uint8_t(g);
        work_.reset(new slc::Work());
        rx_.resize(1 << 16);
    }

    bool valid_address() const { return cfg_.payout_script_len > 0; }
    const std::string& name() const { return name_; }
    const std::string& address() const { return address_; }
    Stats& stats() { return stats_; }

    void run() {
        int backoff = 1;
        while (!g_stop) {
            if (session()) backoff = 1;
            stats_.online = false;
            if (g_stop) break;
            if (stats_.denied) {
                // Section 2.1: never retry with the same credentials after "unauthorized".
                logf("[%s] not authorized by the server: this miner stops", name_.c_str());
                return;
            }
            for (int i = 0; i < backoff * 10 && !g_stop; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
            backoff = std::min(backoff * 2, 30);
        }
    }

private:
    // Returns true if the session got as far as receiving a job.
    bool session() {
        std::string err;
        if (!conn_.open(opt_, &err)) {
            logf("[%s] %s:%d: %s", name_.c_str(), opt_.host.c_str(), opt_.port, err.c_str());
            return false;
        }
        slc::FrameReader reader(rx_.data(), rx_.size());
        reader_ = &reader;
        have_job_ = false;
        registered_ = false;
        bool got_job = false;
        slc::target_from_nbits(0x1d00ffff, target_);  // difficulty 1, targetId 0 until SetTarget
        target_id_ = 0;
        have_target_ = false;
        for (PendingShare& p : pending_) p.used = false;  // shareIds are per session
        in_flight_ = 0;
        window_full_logged_ = false;

        uint8_t tx[256];
        std::string agent = std::string("sl-swarm/") + SLC_VERSION + " (cpu; libslclient)";
        double nominal = opt_.hashrate > 0 ? opt_.hashrate : 2e6;
        size_t n = slc::encode_register_request(tx, sizeof(tx), name_.c_str(), agent.c_str(), uint64_t(nominal));
        if (!conn_.write_all(tx, n)) return close_session(false);

        auto last_rx = Clock::now();
        while (!g_stop) {
            // Drain the socket without blocking (short wait if idle).
            int wait_ms = ready() ? 0 : 200;
            int pr = conn_.wait_readable(wait_ms);
            if (pr < 0 && errno != EINTR) return close_session(got_job);
            if (pr > 0) {
                ssize_t r = conn_.read(reader.write_ptr(), reader.space());
                if (r <= 0) {
                    logf("[%s] disconnected by server", name_.c_str());
                    return close_session(got_job);
                }
                reader.commit(size_t(r));
                last_rx = Clock::now();
                const uint8_t* frame;
                uint32_t len;
                int st;
                while ((st = reader.next(&frame, &len)) == slc::FRAME_READY) {
                    if (!handle_frame(frame, len)) return close_session(got_job);
                    reader.consume();
                }
                if (st != slc::FRAME_NEED_MORE) {  // section 1.1: fail closed
                    logf("[%s] %s, reconnecting", name_.c_str(),
                         st == slc::FRAME_TOO_BIG ? "message larger than the receive buffer"
                                                  : "invalid message header (server older than spec v0.2.0?)");
                    return close_session(got_job);
                }
                if (have_job_) got_job = true;
            }
            if (!ready()) {
                if (Clock::now() - last_rx > std::chrono::seconds(120)) {
                    logf("[%s] no job for 120 s, reconnecting", name_.c_str());
                    return close_session(got_job);
                }
                continue;
            }
            if (!hash_chunk()) return close_session(got_job);
        }
        return close_session(got_job);
    }

    // Section 2.1: a session declaring a nominal hashrate (sl-swarm always
    // does) hashes only once both SetTarget and MiningJob have arrived.
    bool ready() const { return have_job_ && have_target_; }

    bool close_session(bool result) {
        conn_.close();
        reader_ = nullptr;
        stats_.online = false;
        return result;
    }

    bool handle_frame(const uint8_t* frame, uint32_t len) {
        slc::Message m;
        slc::DecodeResult r = slc::decode_message(frame, len, &m);
        if (r == slc::DECODE_UNKNOWN_TYPE) return true;  // future message: ignore
        if (r != slc::DECODE_OK) {
            logf("[%s] bad frame from server (%s), reconnecting", name_.c_str(), slc::decode_result_str(r));
            return false;
        }
        switch (m.type) {
            case slc::MSG_REGISTER_RESPONSE: return on_register(m.register_response);
            case slc::MSG_SET_TARGET:
                // Section 5: applied at once; every later share echoes its targetId.
                std::memcpy(target_, m.set_target.target.data, 32);
                target_id_ = m.set_target.target_id;
                have_target_ = true;
                stats_.share_diff = slc::difficulty_from_target(target_);
                if (g_verbose)
                    logf("[%s] share difficulty %.6g (target id %u)", name_.c_str(), stats_.share_diff.load(),
                         unsigned(target_id_));
                return true;
            case slc::MSG_MINING_JOB: on_job(m.mining_job); return true;
            case slc::MSG_SHARE_RESPONSE: on_share_response(m.share_response); return true;
        }
        return true;
    }

    bool on_register(const slc::RegisterResponse& r) {
        if (r.status != slc::REG_ACCEPTED) {
            std::string why = server_text(r.reject_reason);
            if (r.status == slc::REG_UNAUTHORIZED) {
                logf("[%s] registration unauthorized (%s)", name_.c_str(), why.c_str());
                stats_.denied = true;
            } else {
                logf("[%s] registration rejected (%s)", name_.c_str(), why.c_str());
            }
            return false;
        }
        // Section 2.1: networkMagic must match the configured chain: --magic if
        // given, otherwise the payout address (mainnet vs test networks).
        if (opt_.check_magic && r.network_magic != opt_.magic) {
            logf("[%s] network magic 0x%08x != expected 0x%08x, refusing to mine", name_.c_str(), r.network_magic,
                 opt_.magic);
            g_stop = true;
            return false;
        }
        if (!opt_.check_magic && (r.network_magic == slc::MAGIC_MAINNET) != (addr_net_ == slc::ADDR_MAINNET)) {
            logf("[%s] %s is a %s address but the server's network is %s (magic 0x%08x), refusing to mine",
                 name_.c_str(), address_.c_str(), addr_net_ == slc::ADDR_MAINNET ? "mainnet" : "test-network",
                 slc::network_name(r.network_magic), unsigned(r.network_magic));
            g_stop = true;
            return false;
        }
        en1_len_ = uint8_t(r.session_extranonce.len);
        std::memcpy(en1_, r.session_extranonce.data, en1_len_);
        registered_ = true;
        stats_.online = true;
        char en[17];
        slc::hex_encode(en1_, en1_len_, en);
        logf("[%s] registered with %s (network %s, magic 0x%08x), extranonce %s, payout %s", name_.c_str(),
             server_text(r.server_agent).c_str(), slc::network_name(r.network_magic), unsigned(r.network_magic), en,
             address_.c_str());
        return true;
    }

    void on_job(const slc::MiningJob& job) {
        if (!registered_) return;
        slc::PrepareResult pr = slc::prepare_work(job, en1_, en1_len_, cfg_, work_.get());
        if (pr != slc::PREPARE_OK) {
            logf("[%s] job %u refused: %s", name_.c_str(), job.job_id, slc::prepare_result_str(pr));
            have_job_ = false;
            return;
        }
        if (opt_.require_payout && work_->payout_sats == 0) {
            logf("[%s] job %u pays nothing to %s (server-managed payout), refusing (--require-payout)",
                 name_.c_str(), job.job_id, address_.c_str());
            have_job_ = false;
            return;
        }
        en2_ = 0;
        nonce_ = 0;
        load_header();
        have_job_ = true;
        if (g_verbose)
            logf("[%s] job %u height %u, claiming %.8f BTC, network diff %.6g", name_.c_str(), job.job_id,
                 job.height, double(work_->payout_sats) / 1e8, slc::difficulty_from_target(work_->network_target));
    }

    void load_header() {
        uint8_t header[80];
        slc::work_header(*work_, en2_, header);
        slc::header_hasher_init(&hasher_, header);
    }

    void on_share_response(const slc::ShareResponse& r) {
        PendingShare& p = pending_[r.share_id];
        if (!p.used) {
            logf("[%s] response for unknown share %u ignored", name_.c_str(), r.share_id);
            return;
        }
        p.used = false;
        --in_flight_;
        window_full_logged_ = false;
        std::string reason = server_text(r.reason);
        if (r.status == slc::SHARE_ACCEPTED) {
            stats_.accepted++;
            if (g_verbose) logf("[%s] share %u accepted (diff %.6g)", name_.c_str(), r.share_id, p.difficulty);
        } else if (r.status == slc::SHARE_STALE) {
            stats_.stale++;
            logf("[%s] share %u stale (%s)", name_.c_str(), r.share_id, reason.c_str());
        } else {
            stats_.rejected++;
            logf("[%s] share %u REJECTED (%s)", name_.c_str(), r.share_id, reason.c_str());
        }
        if (r.block_found) {
            stats_.blocks++;
            logf("[%s] *** BLOCK FOUND at height %u, %.8f BTC to %s ***", name_.c_str(), p.height,
                 double(work_->payout_sats) / 1e8, address_.c_str());
        }
    }

    // Hashes one chunk of nonces, honouring the hashrate cap. False on socket error.
    bool hash_chunk() {
        const double rate = opt_.hashrate;
        const uint32_t chunk = rate > 0 ? uint32_t(std::max(64.0, std::min(rate / 50.0, 1e6))) : 1u << 16;
        auto start = Clock::now();
        uint8_t hash[32];
        uint32_t done = 0;
        while (done < chunk) {
            uint32_t nonce = nonce_++;
            ++done;
            slc::header_hasher_hash(&hasher_, nonce, hash);
            // Submit shares and block candidates: on very easy test networks the
            // server may set a share target harder than the network target, and
            // a hash meeting only the network target is still a block.
            if (slc::hash_meets_target(hash, target_) || slc::hash_meets_target(hash, work_->network_target)) {
                if (!submit(nonce, hash)) return false;
            }
            if (nonce_ == 0) {  // nonce space exhausted: roll extranonce2
                ++en2_;
                load_header();
                break;
            }
        }
        stats_.hashes += done;
        if (rate > 0) {
            auto due = start + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(done / rate));
            std::this_thread::sleep_until(due);
        }
        return true;
    }

    bool submit(uint32_t nonce, const uint8_t hash[32]) {
        const bool block = slc::hash_meets_target(hash, work_->network_target);
        // Section 2.3: a shareId is never reused while its response is
        // outstanding. Regular shares stop at 16 in flight; a block candidate
        // may take any free id.
        if (in_flight_ >= (block ? 256u : kMaxInFlight)) {
            if (!window_full_logged_)
                logf("[%s] %u shares await a response, dropping shares until one arrives", name_.c_str(),
                     in_flight_);
            window_full_logged_ = true;
            return true;
        }
        uint8_t id = next_share_id_;
        while (pending_[id].used) ++id;
        uint8_t tx[512];
        size_t n = slc::work_encode_share(*work_, en2_, nonce, id, target_id_, tx, sizeof(tx));
        if (n == 0) return true;
        if (!conn_.write_all(tx, n)) return false;
        next_share_id_ = uint8_t(id + 1);
        PendingShare& p = pending_[id];
        p.used = true;
        p.difficulty = slc::difficulty_from_hash(hash);
        p.height = work_->height;
        ++in_flight_;
        if (block)
            logf("[%s] candidate block! hash diff %.6g >= network %.6g", name_.c_str(), p.difficulty,
                 slc::difficulty_from_target(work_->network_target));
        return true;
    }

    static constexpr unsigned kMaxInFlight = 16;  // section 2.3 recommendation

    const Options& opt_;
    std::string name_;
    std::string address_;
    slc::AddrNet addr_net_ = slc::ADDR_INVALID;
    slc::MinerConfig cfg_;
    std::unique_ptr<slc::Work> work_;
    std::vector<uint8_t> rx_;
    slc::FrameReader* reader_ = nullptr;
    slc::HeaderHasher hasher_;
    uint8_t target_[32];
    uint8_t target_id_ = 0;  // SetTarget.targetId of target_ (0: default target)
    bool have_target_ = false;
    uint8_t en1_[8];
    uint8_t en1_len_ = 0;
    uint64_t en2_ = 0;
    uint32_t nonce_ = 0;
    uint8_t next_share_id_ = 0;
    PendingShare pending_[256];
    unsigned in_flight_ = 0;
    bool window_full_logged_ = false;
    bool have_job_ = false;
    bool registered_ = false;
    Conn conn_;
    Stats stats_;
};

void print_stats(std::vector<std::unique_ptr<Miner>>& miners, std::vector<uint64_t>& last, double seconds) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    double total_rate = 0;
    uint32_t acc = 0, st = 0, rej = 0, blk = 0;
    std::printf("%-10s %-7s %12s %12s %8s %6s %6s %6s\n", "worker", "state", "hashrate", "share diff", "accepted",
                "stale", "reject", "blocks");
    for (size_t i = 0; i < miners.size(); ++i) {
        Stats& s = miners[i]->stats();
        uint64_t h = s.hashes.load();
        double rate = double(h - last[i]) / seconds;
        last[i] = h;
        total_rate += rate;
        acc += s.accepted;
        st += s.stale;
        rej += s.rejected;
        blk += s.blocks;
        const char* state = s.denied ? "denied" : s.online ? "online" : "offline";
        std::printf("%-10s %-7s %12s %12.6g %8u %6u %6u %6u\n", miners[i]->name().c_str(), state,
                    fmt_rate(rate).c_str(), s.share_diff.load(), s.accepted.load(), s.stale.load(), s.rejected.load(),
                    s.blocks.load());
    }
    std::printf("%-10s %-7s %12s %12s %8u %6u %6u %6u\n\n", "TOTAL", "", fmt_rate(total_rate).c_str(), "", acc, st,
                rej, blk);
    std::fflush(stdout);
}

void on_signal(int) { g_stop = true; }

}  // namespace

int main(int argc, char** argv) {
    Options opt;
    if (!parse_args(argc, argv, &opt)) {
        usage();
        return 2;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);  // TLS writes to a closed socket must not kill the swarm
    if (opt.tls) {
#ifdef SLSWARM_TLS
        if (!tls_init(opt)) return 2;
#else
        std::fprintf(stderr, "this sl-swarm was built without TLS support\n");
        return 2;
#endif
    }

    // One payout address per miner: explicit list, or fresh ones from Bitcoin Core.
    std::vector<std::string> addresses;
    for (int i = 0; i < opt.miners; ++i) {
        if (!opt.addresses.empty()) {
            addresses.push_back(opt.addresses[size_t(i) % opt.addresses.size()]);
            continue;
        }
        if (opt.rpc_url.empty()) {
            std::fprintf(stderr, "need --address or --rpc to know where to pay the miners\n");
            return 2;
        }
        char label[64];
        snprintf(label, sizeof(label), "%s-%02d", opt.name.c_str(), i + 1);
        std::string addr, err;
        int tries = 0;
        while (!rpc_address_for_label(opt.rpc_url, label, &addr, &err)) {
            if (g_stop || ++tries > 60) {
                std::fprintf(stderr, "cannot get an address from Bitcoin Core: %s\n", err.c_str());
                return 1;
            }
            logf("waiting for Bitcoin Core wallet (%s)", err.c_str());
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
        addresses.push_back(addr);
    }

    std::vector<std::unique_ptr<Miner>> miners;
    for (int i = 0; i < opt.miners; ++i) {
        miners.emplace_back(new Miner(opt, i, addresses[size_t(i)]));
        if (!miners.back()->valid_address()) {
            std::fprintf(stderr, "invalid payout address: %s\n", addresses[size_t(i)].c_str());
            return 2;
        }
    }
    logf("sl-swarm %s: %d miner(s) -> %s:%d%s, %s each", SLC_VERSION, opt.miners, opt.host.c_str(), opt.port,
         opt.tls ? (opt.tls_insecure ? " (TLS, unverified)" : " (TLS)") : "",
         opt.hashrate > 0 ? fmt_rate(opt.hashrate).c_str() : "unthrottled");

    std::vector<std::thread> threads;
    for (auto& m : miners) threads.emplace_back([&m]() { m->run(); });

    std::vector<uint64_t> last(miners.size(), 0);
    auto begin = Clock::now();
    auto last_print = begin;
    while (!g_stop) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        auto now = Clock::now();
        if (opt.duration > 0 && now - begin >= std::chrono::seconds(opt.duration)) g_stop = true;
        double elapsed = std::chrono::duration<double>(now - last_print).count();
        if (elapsed >= opt.stats_interval) {
            print_stats(miners, last, elapsed);
            last_print = now;
        }
    }
    for (auto& t : threads) t.join();
    double elapsed = std::chrono::duration<double>(Clock::now() - last_print).count();
    print_stats(miners, last, std::max(elapsed, 0.001));
    return 0;
}
