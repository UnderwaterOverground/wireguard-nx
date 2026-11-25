// See web_import.hpp.
#include <stratosphere.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <strings.h>

extern "C" {
#include "wgnx.h"
}
#include "wgnx_ctl.h"

#include "import_page.h"
#include "key_text.hpp"
#include "log.hpp"
#include "stack_watch.hpp"
#include "web_import.hpp"

namespace ams::web_import {

    namespace {

        constexpr const char ConfigDir[] = "sdmc:/config/wireguard-nx";
        // The key pair offered to servers that want the Switch's public key
        // (private then public, 32 bytes each), kept until a config uses it:
        // the page may be opened again after the key went to the server.
        constexpr const char NewKeyPath[] = "sdmc:/config/wireguard-nx/new-key";
        // Same as the sysmodule's limit for a .conf.
        constexpr size_t ConfMax = 8 * 1024;
        // A request: headers, then a .conf at most.
        constexpr size_t RequestMax = 2 * 1024 + ConfMax;
        constexpr u64 OpenNs = WGNX_CTL_IMPORT_MINUTES * 60'000'000'000ull;
        constexpr u64 ClientIdleNs = 10'000'000'000ull;
        constexpr s64 RoundMs = 50;
        // Requests for other addresses before the page closes (browsers ask
        // for a favicon, so not 1).
        constexpr int MaxWrongRequests = 50;
        constexpr int TokenLen = 8;

        constinit os::SdkMutex g_mutex;  // the state below, and starting/stopping the thread
        constinit SwitchHandler g_on_saved = nullptr;
        constinit u32 g_state = WGNX_CTL_IMPORT_OFF;
        constinit char g_url[WGNX_CTL_IMPORT_TEXT_MAX] = {};
        constinit char g_line[WGNX_CTL_IMPORT_TEXT_MAX] = {};  // the last outcome, for the overlay
        constinit char g_token[TokenLen + 1] = {};
        constinit u64 g_until_ns = 0;
        constinit u32 g_lan_ip = 0, g_lan_mask = 0;  // network order
        constinit u16 g_port = 0;

        constinit std::atomic<bool> g_stop = false;
        constinit std::atomic<bool> g_running = false;  // the thread is in its loop
        constinit bool g_thread_made = false;           // created, not yet waited for (g_mutex)
        // From the heap while the page is open, not kept for good. A saved
        // config is parsed and applied on this thread, which took the ctl
        // thread to 9 KB: room to spare. Its use is logged when it closes.
        constexpr size_t ThreadStackSize = 0x5000;
        constinit void *g_thread_stack = nullptr;
        constinit os::ThreadType g_thread;

        u64 NowNs() { return armTicksToNs(armGetSystemTick()); }

        void SetLine(const char *text) {
            std::scoped_lock lk(g_mutex);
            util::SNPrintf(g_line, sizeof g_line, "%s", text);
        }

        bool FileExists(const char *path) {
            fs::DirectoryEntryType type;
            return R_SUCCEEDED(fs::GetEntryType(std::addressof(type), path)) && type == fs::DirectoryEntryType_File;
        }

        bool WriteFile(const char *path, const void *data, size_t len) {
            static_cast<void>(fs::DeleteFile(path));
            if (R_FAILED(fs::CreateFile(path, static_cast<s64>(len)))) return false;
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write))) return false;
            ON_SCOPE_EXIT { fs::CloseFile(f); };
            return R_SUCCEEDED(fs::WriteFile(f, 0, data, len, fs::WriteOption::Flush));
        }

        // The offered key pair: the saved one, else a new one (saved).
        bool NewKey(u8 *private_key, u8 *public_key) {
            u8 pair[64];
            fs::FileHandle f;
            if (R_SUCCEEDED(fs::OpenFile(std::addressof(f), NewKeyPath, fs::OpenMode_Read))) {
                size_t got = 0;
                const bool ok = R_SUCCEEDED(fs::ReadFile(std::addressof(got), f, 0, pair, sizeof pair)) && got == sizeof pair;
                fs::CloseFile(f);
                if (ok) {
                    std::memcpy(private_key, pair, 32);
                    std::memcpy(public_key, pair + 32, 32);
                    return true;
                }
            }
            if (!wgnx_keypair(pair, pair + 32) || !WriteFile(NewKeyPath, pair, sizeof pair)) return false;
            std::memcpy(private_key, pair, 32);
            std::memcpy(public_key, pair + 32, 32);
            Log("import: made a key pair for the page");
            return true;
        }

        // ---- HTTP --------------------------------------------------------

        bool SendAll(int fd, const char *data, size_t len) {
            // Non-blocking: bounded, in case the other end stops reading.
            for (int tries = 0; len > 0 && tries < 100; tries++) {
                const ssize_t n = ::send(fd, data, len, 0);
                if (n > 0) {
                    data += n;
                    len -= static_cast<size_t>(n);
                    tries = 0;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    os::SleepThread(TimeSpan::FromMilliSeconds(20));
                } else {
                    return false;
                }
            }
            return len == 0;
        }

        void Respond(int fd, int code, const char *type, const void *body, size_t len, bool gzip = false) {
            const char *reason = code == 200 ? "OK" : code == 400 ? "Bad Request" : code == 404 ? "Not Found" : code == 413 ? "Payload Too Large" : "Error";
            char head[256];
            const int n = util::SNPrintf(head, sizeof head,
                                         "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n%sCache-Control: no-store\r\n"
                                         "Connection: close\r\n\r\n",
                                         code, reason, type, len, gzip ? "Content-Encoding: gzip\r\n" : "");
            if (SendAll(fd, head, static_cast<size_t>(n)) && len) SendAll(fd, static_cast<const char *>(body), len);
        }

        void RespondText(int fd, int code, const char *text) {
            Respond(fd, code, "text/plain; charset=utf-8", text, std::strlen(text));
        }

        // %xx and + in a query value, into out (cap bytes, NUL-terminated).
        void UrlDecode(const char *in, size_t len, char *out, size_t cap) {
            size_t o = 0;
            auto hex = [](char c) { return c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1; };
            for (size_t i = 0; i < len && o + 1 < cap; i++) {
                if (in[i] == '%' && i + 2 < len && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0) {
                    out[o++] = static_cast<char>(hex(in[i + 1]) * 16 + hex(in[i + 2]));
                    i += 2;
                } else {
                    out[o++] = in[i] == '+' ? ' ' : in[i];
                }
            }
            out[o] = 0;
        }

        // A file name for the .conf, from what the user typed: letters,
        // digits, - and _ (spaces become -), at most 40 of them.
        void CleanName(const char *in, char *out, size_t cap) {
            size_t o = 0;
            for (; *in && o + 1 < cap && o < 40; in++) {
                const char c = *in;
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') out[o++] = c;
                else if (c == ' ' && o > 0 && out[o - 1] != '-') out[o++] = '-';
                else if (c == '.') break;  // "home.conf" -> "home"
            }
            while (o > 0 && out[o - 1] == '-') o--;
            out[o] = 0;
        }

        // Whether the [Interface] section has a PrivateKey line, and where the
        // line after its header starts (-1: no [Interface]).
        bool HasPrivateKey(const char *conf, size_t len, ptrdiff_t *after_header) {
            *after_header = -1;
            bool in_interface = false;
            for (size_t i = 0; i < len;) {
                size_t end = i;
                while (end < len && conf[end] != '\n') end++;
                size_t a = i, b = end;
                while (a < b && (conf[a] == ' ' || conf[a] == '\t' || conf[a] == '\r')) a++;
                while (b > a && (conf[b - 1] == ' ' || conf[b - 1] == '\t' || conf[b - 1] == '\r')) b--;
                if (a < b && conf[a] == '[') {
                    in_interface = b - a == 11 && strncasecmp(conf + a, "[interface]", 11) == 0;
                    if (in_interface && *after_header < 0) *after_header = static_cast<ptrdiff_t>(end < len ? end + 1 : end);
                } else if (in_interface && b - a > 10 && strncasecmp(conf + a, "privatekey", 10) == 0) {
                    size_t k = a + 10;
                    while (k < b && (conf[k] == ' ' || conf[k] == '\t')) k++;
                    if (k < b && conf[k] == '=') return true;
                }
                i = end + 1;
            }
            return false;
        }

        // An error's "line N: ..." counted the lines the Switch put in
        // (`added` lines, the first of them line `at`): renumber it to the
        // line as sent.
        void LineAsSent(char *err, size_t cap, u32 at, u32 added) {
            if (!added || std::strncmp(err, "line ", 5) != 0) return;
            char *end = nullptr;
            const unsigned long n = std::strtoul(err + 5, &end, 10);
            if (end == err + 5 || n < at) return;
            char rest[160];
            util::SNPrintf(rest, sizeof rest, "%s", end);
            util::SNPrintf(err, cap, "line %lu%s", n >= at + added ? n - added : static_cast<unsigned long>(at), rest);
        }

        // Saves a config sent from the page and switches to it.
        void SaveConf(int fd, const char *query, size_t query_len, char *body, size_t len) {
            if (len == 0) return RespondText(fd, 400, "That was empty: paste a config or choose a file.");
            if (len > ConfMax) return RespondText(fd, 413, "That's too big for a WireGuard config (8 KB at most).");
            // Without a PrivateKey: the offered key's private half goes in.
            // On the heap only while saving: nothing kept for good.
            auto conf_buf = std::unique_ptr<char[]>(new (std::nothrow) char[ConfMax + 128]);
            if (!conf_buf) return RespondText(fd, 400, "The Switch is short of memory: try again in a moment.");
            char *conf = conf_buf.get();
            constexpr size_t ConfCap = ConfMax + 128;
            size_t n = 0;
            bool own_key = false;
            ptrdiff_t after = -1;
            u32 added_at = 0, added = 0;  // lines the Switch put in
            if (!HasPrivateKey(body, len, &after)) {
                u8 priv[32], pub[32];
                if (!NewKey(priv, pub)) return RespondText(fd, 400, "The config has no PrivateKey, and the Switch couldn't make one.");
                char line[key_text::Len + 16];
                char text[key_text::Len + 1];
                key_text::Encode(priv, text);
                const int ln = util::SNPrintf(line, sizeof line, "PrivateKey = %s\n", text);
                if (after < 0) {
                    // No [Interface] at all: start one, so the error (if any)
                    // is about what's really missing.
                    n = static_cast<size_t>(util::SNPrintf(conf, ConfCap, "[Interface]\n%s", line));
                    std::memcpy(conf + n, body, len);
                    n += len;
                    added_at = 1;
                    added = 2;
                } else {
                    std::memcpy(conf, body, static_cast<size_t>(after));
                    n = static_cast<size_t>(after);
                    added_at = 1;
                    for (size_t i = 0; i < n; i++) added_at += conf[i] == '\n';
                    if (n > 0 && conf[n - 1] != '\n') {
                        conf[n++] = '\n';
                        added_at++;
                    }
                    added = 1;
                    std::memcpy(conf + n, line, static_cast<size_t>(ln));
                    n += static_cast<size_t>(ln);
                    std::memcpy(conf + n, body + after, len - static_cast<size_t>(after));
                    n += len - static_cast<size_t>(after);
                }
                own_key = true;
                std::memset(priv, 0, sizeof priv);
            } else {
                std::memcpy(conf, body, len);
                n = len;
            }
            char err[160];
            if (!wgnx_conf_check(conf, n, err, sizeof err)) {
                LineAsSent(err, sizeof err, added_at, added);
                char msg[300];
                util::SNPrintf(msg, sizeof msg, "The Switch can't use that config: %s.", err);
                Log("import: an upload didn't load: %s", err);
                SetLine(msg);
                // The page says what to do as well.
                util::SNPrintf(msg, sizeof msg, "The Switch can't use that config: %s.\n\n"
                               "Copy the whole config from your server again, from [Interface] to the end, and send it again.", err);
                return RespondText(fd, 400, msg);
            }
            // name= from the query, else wg0; never over an existing file.
            char wanted[64] = {}, base[48] = {};
            for (const char *q = query; q < query + query_len;) {
                const char *amp = static_cast<const char *>(std::memchr(q, '&', static_cast<size_t>(query + query_len - q)));
                const char *end = amp ? amp : query + query_len;
                if (end - q > 5 && std::strncmp(q, "name=", 5) == 0) UrlDecode(q + 5, static_cast<size_t>(end - q - 5), wanted, sizeof wanted);
                q = end + 1;
            }
            CleanName(wanted, base, sizeof base);
            if (!base[0]) util::SNPrintf(base, sizeof base, "wg0");
            char name[WGNX_CTL_CONF_NAME_MAX], path[128];
            bool found = false;
            for (int i = 1; i <= 20 && !found; i++) {
                if (i == 1) util::SNPrintf(name, sizeof name, "%s.conf", base);
                else util::SNPrintf(name, sizeof name, "%s-%d.conf", base, i);
                util::SNPrintf(path, sizeof path, "%s/%s", ConfigDir, name);
                found = !FileExists(path);
            }
            const bool saved = found && WriteFile(path, conf, n);
            std::memset(conf, 0, ConfCap);  // it holds a private key
            if (!saved) return RespondText(fd, 400, "The Switch couldn't save it on the SD card.");
            if (own_key) static_cast<void>(fs::DeleteFile(NewKeyPath));
            Log("import: saved %s%s", name, own_key ? " (with the key the page offered)" : "");
            const u32 rc = g_on_saved ? g_on_saved(name) : static_cast<u32>(WGNX_CTL_CONF_BUSY);
            char msg[220];
            if (rc == WGNX_CTL_CONF_OK) {
                util::SNPrintf(msg, sizeof msg, "Saved as %s, and the Switch is using it now. Check the WireGuard overlay to see it connect.", name);
            } else {
                util::SNPrintf(msg, sizeof msg, "Saved as %s. Pick it under Config in the WireGuard overlay to use it.", name);
            }
            RespondText(fd, 200, msg);
            char line[WGNX_CTL_IMPORT_TEXT_MAX];
            util::SNPrintf(line, sizeof line, rc == WGNX_CTL_CONF_OK ? "Saved as %s, and now in use." : "Saved as %s. Pick it under Config.", name);
            {
                std::scoped_lock lk(g_mutex);
                util::SNPrintf(g_line, sizeof g_line, "%s", line);
                g_state = WGNX_CTL_IMPORT_SAVED;
            }
            g_stop = true;  // one config per opening
        }

        // One whole request in buf (len bytes, headers end at body).
        void Handle(int fd, char *buf, size_t body, size_t len, int *wrong) {
            // "GET /token/key HTTP/1.1"
            char *sp1 = static_cast<char *>(std::memchr(buf, ' ', body));
            char *sp2 = sp1 ? static_cast<char *>(std::memchr(sp1 + 1, ' ', static_cast<size_t>(buf + body - sp1 - 1))) : nullptr;
            if (!sp1 || !sp2) return RespondText(fd, 400, "Bad request");
            const bool get = sp1 - buf == 3 && std::strncmp(buf, "GET", 3) == 0;
            const bool post = sp1 - buf == 4 && std::strncmp(buf, "POST", 4) == 0;
            const char *path = sp1 + 1;
            size_t path_len = static_cast<size_t>(sp2 - path);
            const char *query = static_cast<const char *>(std::memchr(path, '?', path_len));
            size_t query_len = 0;
            if (query) {
                query_len = path_len - static_cast<size_t>(query - path) - 1;
                path_len = static_cast<size_t>(query - path);
                query++;
            } else {
                query = "";
            }
            const size_t tl = std::strlen(g_token);
            if (path_len < 1 + tl || path[0] != '/' || std::memcmp(path + 1, g_token, tl) != 0 ||
                (path_len > 1 + tl && path[1 + tl] != '/')) {
                ++*wrong;
                return RespondText(fd, 404, "Not found. Scan the code on the Switch again: its address changes each time Add config opens.");
            }
            const char *rest = path + 1 + tl;
            const size_t rest_len = path_len - 1 - tl;
            if (get && (rest_len == 0 || (rest_len == 1 && rest[0] == '/'))) {
                return Respond(fd, 200, "text/html; charset=utf-8", ImportPageGz, sizeof ImportPageGz, true);
            }
            if (get && rest_len == 4 && std::memcmp(rest, "/key", 4) == 0) {
                u8 priv[32], pub[32];
                if (!NewKey(priv, pub)) return RespondText(fd, 400, "The Switch couldn't make a key.");
                std::memset(priv, 0, sizeof priv);
                char text[key_text::Len + 1];
                key_text::Encode(pub, text);
                return RespondText(fd, 200, text);
            }
            if (post && rest_len == 5 && std::memcmp(rest, "/conf", 5) == 0) {
                return SaveConf(fd, query, query_len, buf + body, len - body);
            }
            RespondText(fd, 404, "Not found.");
        }

        // Where the headers end (just past the blank line), 0 if not yet,
        // and Content-Length (0 if none).
        size_t HeaderEnd(const char *buf, size_t len, size_t *content_length) {
            for (size_t i = 3; i < len; i++) {
                if (buf[i - 3] == '\r' && buf[i - 2] == '\n' && buf[i - 1] == '\r' && buf[i] == '\n') {
                    *content_length = 0;
                    for (size_t j = 0; j + 15 < i; j++) {
                        if ((j == 0 || buf[j - 1] == '\n') && strncasecmp(buf + j, "content-length:", 15) == 0) {
                            size_t k = j + 15, v = 0;
                            while (k < i && buf[k] == ' ') k++;
                            while (k < i && buf[k] >= '0' && buf[k] <= '9' && v < 1'000'000) v = v * 10 + static_cast<size_t>(buf[k++] - '0');
                            *content_length = v;
                        }
                    }
                    return i + 1;
                }
            }
            return 0;
        }

        int Listen(u16 port) {
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0) return -1;
            const int one = 1;
            static_cast<void>(::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one));
            sockaddr_in a = {};
            a.sin_family = AF_INET;
            a.sin_port = htons(port);
            a.sin_addr.s_addr = g_lan_ip;  // the console's own network only, never the tunnel
            const int flags = ::fcntl(fd, F_GETFL, 0);
            if (::bind(fd, reinterpret_cast<sockaddr *>(&a), sizeof a) != 0 || ::listen(fd, 2) != 0 || flags < 0 ||
                ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
                ::close(fd);
                return -1;
            }
            return fd;
        }

        void ThreadMain(void *) {
            const int lfd = Listen(g_port);
            if (lfd < 0) {
                Log("import: cannot listen on port %u (errno %d)", g_port, errno);
                std::scoped_lock lk(g_mutex);
                g_state = WGNX_CTL_IMPORT_FAILED;
                util::SNPrintf(g_line, sizeof g_line, "The Switch couldn't open the page (port %u is taken). Restart the Switch and try again.", g_port);
                g_running = false;
                return;
            }
            auto buf = std::unique_ptr<char[]>(new (std::nothrow) char[RequestMax + 1]);
            int cfd = -1;
            size_t have = 0;
            u64 client_since = 0;
            int wrong = 0;
            const char *why = nullptr;
            auto drop = [&] {
                if (cfd >= 0) ::close(cfd);
                cfd = -1;
                have = 0;
            };
            while (!g_stop && buf) {
                const u64 now = NowNs();
                {
                    std::scoped_lock lk(g_mutex);
                    static_assert(WGNX_CTL_IMPORT_MINUTES == 10, "the message below");
                    if (now >= g_until_ns) why = "Closed after 10 minutes. Open Add config again to send one.";
                }
                if (why) break;
                if (wrong >= MaxWrongRequests) {
                    why = "Closed: too many requests for other addresses.";
                    break;
                }
                pollfd fds[2] = {{lfd, POLLIN, 0}, {cfd, POLLIN, 0}};
                const int rc = ::poll(fds, cfd >= 0 ? 2 : 1, 0);
                if (rc > 0 && (fds[0].revents & POLLIN) && cfd < 0) {
                    sockaddr_in from = {};
                    socklen_t fl = sizeof from;
                    const int fd = ::accept(lfd, reinterpret_cast<sockaddr *>(&from), &fl);
                    if (fd >= 0) {
                        if ((from.sin_addr.s_addr & g_lan_mask) != (g_lan_ip & g_lan_mask)) {
                            const u8 *b = reinterpret_cast<const u8 *>(&from.sin_addr.s_addr);
                            Log("import: refused %u.%u.%u.%u (not on this network)", b[0], b[1], b[2], b[3]);
                            ::close(fd);
                        } else {
                            const int flags = ::fcntl(fd, F_GETFL, 0);
                            if (flags >= 0) static_cast<void>(::fcntl(fd, F_SETFL, flags | O_NONBLOCK));
                            cfd = fd;
                            client_since = now;
                        }
                    }
                }
                if (cfd >= 0 && rc > 0 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
                    const ssize_t n = ::recv(cfd, buf.get() + have, RequestMax - have, 0);
                    if (n <= 0 && !(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
                        drop();
                    } else if (n > 0) {
                        have += static_cast<size_t>(n);
                        buf[have] = 0;
                        size_t content_length = 0;
                        const size_t body = HeaderEnd(buf.get(), have, &content_length);
                        if (body && content_length > ConfMax) {
                            RespondText(cfd, 413, "That's too big for a WireGuard config (8 KB at most).");
                            drop();
                        } else if (body && have >= body + content_length) {
                            Handle(cfd, buf.get(), body, body + content_length, &wrong);
                            drop();
                        } else if (have >= RequestMax) {
                            RespondText(cfd, 413, "Too big.");
                            drop();
                        }
                    }
                }
                if (cfd >= 0 && now - client_since > ClientIdleNs) drop();
                os::SleepThread(TimeSpan::FromMilliSeconds(RoundMs));
            }
            drop();
            ::close(lfd);
            if (buf) std::memset(buf.get(), 0, RequestMax + 1);
            {
                std::scoped_lock lk(g_mutex);
                if (!buf) why = "The Switch is short of memory: try again in a moment.";
                if (g_state == WGNX_CTL_IMPORT_WAITING) {
                    g_state = why ? WGNX_CTL_IMPORT_FAILED : WGNX_CTL_IMPORT_OFF;
                    if (why) util::SNPrintf(g_line, sizeof g_line, "%s", why);
                }
            }
            Log("import: page closed%s%s", why ? ": " : "", why ? why : "");
            g_running = false;
        }

        // A finished thread's resources (g_mutex held).
        void Reap() {
            if (!g_thread_made) return;
            os::WaitThread(std::addressof(g_thread));
            os::DestroyThread(std::addressof(g_thread));
            g_thread_made = false;
            // The stack grows down: the painted bytes left at the bottom were
            // never used.
            const u8 *p = static_cast<const u8 *>(g_thread_stack);
            size_t untouched = 0;
            while (untouched < ThreadStackSize && p[untouched] == 0xA5) untouched++;
            Log("import: stack used %zu/%zu KB (max)", (ThreadStackSize - untouched + 1023) / 1024, ThreadStackSize / 1024);
            std::free(g_thread_stack);
            g_thread_stack = nullptr;
        }

    }

    void Initialize(SwitchHandler on_saved) {
        g_on_saved = on_saved;
    }

    u32 Start(char *text, size_t cap) {
        std::scoped_lock lk(g_mutex);
        if (g_running) {
            // Already open: keep it open from now.
            g_until_ns = NowNs() + OpenNs;
            util::SNPrintf(text, cap, "%s", g_url);
            return WGNX_CTL_IMPORT_WAITING;
        }
        Reap();
        u32 ip = 0, mask = 0, gw = 0, dns1 = 0, dns2 = 0;
        if (R_FAILED(nifmGetCurrentIpConfigInfo(&ip, &mask, &gw, &dns1, &dns2)) || ip == 0) {
            util::SNPrintf(text, cap, "Connect the Switch to Wi-Fi first.");
            return WGNX_CTL_IMPORT_FAILED;
        }
        g_lan_ip = ip;
        g_lan_mask = mask ? mask : 0xFFFFFFFFu;
        // A new address each time: 8 letters and digits (no 0, O, 1, I, L).
        static constexpr char Alphabet[] = "abcdefghjkmnpqrstuvwxyz23456789";
        u8 r[TokenLen];
        os::GenerateRandomBytes(r, sizeof r);
        for (int i = 0; i < TokenLen; i++) g_token[i] = Alphabet[r[i] % (sizeof Alphabet - 1)];
        g_token[TokenLen] = 0;
        // Port 80 makes the shortest address; 8080 if something has it.
        g_port = 80;
        const int probe = Listen(80);
        if (probe < 0) g_port = 8080;
        else ::close(probe);
        // Not inet_ntoa: its buffer is shared with other threads' logging.
        const u8 *b = reinterpret_cast<const u8 *>(&ip);
        char host[24];
        if (g_port == 80) util::SNPrintf(host, sizeof host, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        else util::SNPrintf(host, sizeof host, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], g_port);
        util::SNPrintf(g_url, sizeof g_url, "http://%s/%s", host, g_token);
        g_until_ns = NowNs() + OpenNs;
        g_state = WGNX_CTL_IMPORT_WAITING;
        g_line[0] = 0;
        g_stop = false;
        g_running = true;
        g_thread_stack = std::aligned_alloc(os::ThreadStackAlignment, ThreadStackSize);
        if (g_thread_stack) stack_watch::Paint(g_thread_stack, ThreadStackSize);
        if (!g_thread_stack || R_FAILED(os::CreateThread(std::addressof(g_thread), ThreadMain, nullptr, g_thread_stack, ThreadStackSize,
                                                         os::GetThreadCurrentPriority(os::GetCurrentThread())))) {
            std::free(g_thread_stack);
            g_thread_stack = nullptr;
            g_running = false;
            g_state = WGNX_CTL_IMPORT_FAILED;
            util::SNPrintf(text, cap, "The Switch couldn't open the page.");
            return g_state;
        }
        g_thread_made = true;
        os::SetThreadNamePointer(std::addressof(g_thread), "wgnx.Import");
        os::StartThread(std::addressof(g_thread));
        Log("import: page open at %s for %d minutes", g_url, WGNX_CTL_IMPORT_MINUTES);
        util::SNPrintf(text, cap, "%s", g_url);
        return WGNX_CTL_IMPORT_WAITING;
    }

    void Stop() {
        g_stop = true;
        std::scoped_lock lk(g_mutex);
        if (!g_thread_made) return;
        // The thread takes g_mutex too: wait for it without holding it.
        g_mutex.Unlock();
        while (g_running) os::SleepThread(TimeSpan::FromMilliSeconds(10));
        g_mutex.Lock();
        Reap();
        if (g_state == WGNX_CTL_IMPORT_WAITING) g_state = WGNX_CTL_IMPORT_OFF;
    }

    void Tick() {
        if (g_running) return;
        std::scoped_lock lk(g_mutex);
        if (!g_running) Reap();
    }

    u32 GetState(char *text, size_t cap) {
        std::scoped_lock lk(g_mutex);
        util::SNPrintf(text, cap, "%s", g_line);
        return g_state;
    }

    void StopForSleep() {
        if (!g_running) return;
        g_stop = true;
        // The thread closes its sockets within a round (50 ms) unless a
        // request is in hand: give it a second.
        const u64 deadline = NowNs() + 1'000'000'000ull;
        while (g_running && NowNs() < deadline) os::SleepThread(TimeSpan::FromMilliSeconds(10));
        if (g_running) Log("import: page not closed in time for sleep");
    }

}
