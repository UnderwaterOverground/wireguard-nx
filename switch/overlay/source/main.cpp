// WireGuard overlay: status, peers, pause, config and stop/start for the
// wireguard-nx sysmodule, through its wgnx:ctl service (native/ctl/wgnx_ctl.h).
#define TESLA_INIT_IMPL
#include <tesla.hpp>

#include <dirent.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>

#include "wgnx_ctl.h"
#include "qrcodegen.h"
// The newest firmware the sysmodule's Atmosphère libraries know (built from
// the same tree): on a newer major version they abort before wireguard-nx can
// log anything (patches/atmosphere-firmware-major-only.patch).
#include "vapours/ams/ams_target_firmware.h"

namespace {

    // ---- wgnx:ctl client -------------------------------------------------

    // Atmosphère's sm makes a request for a service nobody has registered
    // wait until someone does (for boot ordering), so the overlay would hang
    // when wireguard-nx isn't running: ask whether it exists first.
    bool ServiceExists(const char *name) {
        u8 has = 0;
        const SmServiceName sn = smEncodeName(name);
        Result rc = 0;
        tsl::hlp::doWithSmSession([&] { rc = tipcDispatchInOut(smGetServiceSessionTipc(), 65100, sn, has); });  // see ctl::Main
        return R_SUCCEEDED(rc) && (has & 1);
    }

    // Every wgnx:ctl request runs on this thread, so a sysmodule that doesn't
    // answer (busy, or stuck) can't freeze the overlay: the panel keeps its
    // last answer and says the sysmodule isn't responding. The UI thread
    // only reads the snapshot and posts requests.
    namespace ctl {

        struct Snapshot {
            bool valid = false;  // the thread has looked at least once
            bool have = false;   // a session is open
            bool status_ok = false;
            WgnxCtlStatus status = {};
            char last_error[192] = {};
            char conf_name[WGNX_CTL_CONF_NAME_MAX] = {};
            char public_key[WGNX_CTL_KEY_MAX] = {};
            u32 import_state = 0;
            char import_text[WGNX_CTL_IMPORT_TEXT_MAX] = {};
            WgnxPeerInfo peers[WGNX_CTL_MAX_PEERS] = {};
            u32 peer_count = 0;  // configured, which can be more than fit in peers
        };

        Thread g_thread;
        bool g_started = false;
        UEvent g_wake;
        Mutex g_mutex;  // guards g_snap; never held during a request
        Snapshot g_snap;
        std::atomic<bool> g_quit{false};
        std::atomic<bool> g_wanted{true};          // false: close the session, don't reopen
        std::atomic<int> g_set_paused{-1};         // a SetPaused to send (0 or 1)
        std::atomic<bool> g_pause_pending{false};  // until a status after it is in
        std::atomic<bool> g_stop{false};           // a Stop to send
        std::atomic<bool> g_stop_done{false};
        Result g_stop_rc = 0;
        u32 g_stop_code = 0;
        std::atomic<bool> g_set_conf{false};       // a SetConf to send (g_conf_to_set, under g_mutex)
        std::atomic<bool> g_set_conf_done{false};
        char g_conf_to_set[WGNX_CTL_CONF_NAME_MAX] = {};
        char g_conf_set[WGNX_CTL_CONF_NAME_MAX] = {};  // the name the last SetConf was for
        Result g_set_conf_rc = 0;
        u32 g_set_conf_code = 0;
        std::atomic<u64> g_call_since{0};  // system tick the current request began, 0: none
        // Add config: a StartImport/StopImport to send, and whether to ask
        // GetImport with each refresh (while its page is open).
        std::atomic<bool> g_import_start{false};
        std::atomic<bool> g_import_stop{false};
        std::atomic<bool> g_import_watch{false};
        std::atomic<bool> g_import_start_done{false};
        u32 g_import_start_state = 0;
        char g_import_url[WGNX_CTL_IMPORT_TEXT_MAX] = {};  // or why it didn't open (under g_mutex)

        Service g_session;  // the thread's own
        bool g_open = false;

        template <class F>
        auto Call(F &&f) {
            g_call_since = armGetSystemTick();
            auto r = f();
            g_call_since = 0;
            return r;
        }

        size_t GetString(u32 cmd, char *buf, size_t cap) {
            u32 len = 0;
            const Result rc = Call([&] {
                return serviceDispatchOut(&g_session, cmd, len, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out}, .buffers = {{buf, cap}});
            });
            if (R_FAILED(rc)) {
                buf[0] = 0;
                return 0;
            }
            buf[cap - 1] = 0;
            return len;
        }

        void Close() {
            if (g_open) serviceClose(&g_session);
            g_open = false;
        }

        void Refresh() {
            static Snapshot s;  // keeps the thread's stack small
            s = Snapshot{};
            if (g_open) {
                s.status_ok = R_SUCCEEDED(Call([] { return serviceDispatchOut(&g_session, 0, s.status); }));
                if (!s.status_ok) Close();  // the process went away
            }
            if (s.status_ok) GetString(2, s.last_error, sizeof s.last_error);
            if (s.status_ok) GetString(5, s.conf_name, sizeof s.conf_name);
            // An older sysmodule doesn't have it: then "".
            if (s.status_ok) GetString(7, s.public_key, sizeof s.public_key);
            if (s.status_ok && g_import_watch) {
                Call([&] {
                    return serviceDispatchOut(&g_session, 10, s.import_state, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
                                              .buffers = {{s.import_text, sizeof s.import_text}});
                });
                s.import_text[sizeof s.import_text - 1] = 0;
            }
            if (s.status_ok) {
                u32 n = 0;
                const Result rc = Call([&] {
                    return serviceDispatchOut(&g_session, 4, n, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
                                              .buffers = {{s.peers, sizeof s.peers}});
                });
                s.peer_count = R_SUCCEEDED(rc) ? n : 0;
            }
            s.have = g_open;
            s.valid = true;
            mutexLock(&g_mutex);
            g_snap = s;
            mutexUnlock(&g_mutex);
        }

        void Main(void *) {
            while (!g_quit) {
                if (!g_wanted) {
                    Close();
                } else if (!g_open) {
                    // Only once the service exists (see ServiceExists). Tesla
                    // keeps no sm session open after start-up, so open one
                    // around each use (libnx counts them, across threads too).
                    g_open = Call([] {
                        bool ok = false;
                        tsl::hlp::doWithSmSession([&] { ok = ServiceExists(WGNX_CTL_SERVICE) && R_SUCCEEDED(smGetService(&g_session, WGNX_CTL_SERVICE)); });
                        return ok;
                    });
                }
                if (g_open && g_stop) {
                    struct {
                        u32 code, detail;
                    } out = {};
                    g_stop_rc = Call([&] { return serviceDispatchOut(&g_session, 3, out); });
                    g_stop_code = out.code;
                    g_stop = false;
                    g_stop_done = true;
                }
                const int paused = g_set_paused.exchange(-1);
                if (g_open && paused >= 0) {
                    const u8 v = static_cast<u8>(paused);
                    Call([&] { return serviceDispatchIn(&g_session, 1, v); });
                }
                if (g_open && g_set_conf.exchange(false)) {
                    static char name[WGNX_CTL_CONF_NAME_MAX];
                    mutexLock(&g_mutex);
                    std::snprintf(name, sizeof name, "%s", g_conf_to_set);
                    mutexUnlock(&g_mutex);
                    u32 code = 0;
                    g_set_conf_rc = Call([&] {
                        return serviceDispatchOut(&g_session, 6, code, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_In},
                                                  .buffers = {{name, std::strlen(name)}});
                    });
                    g_set_conf_code = code;
                    std::snprintf(g_conf_set, sizeof g_conf_set, "%s", name);
                    g_set_conf_done = true;
                }
                if (g_open && g_import_stop.exchange(false)) {
                    Call([&] { return serviceDispatch(&g_session, 9); });
                }
                if (g_import_start.exchange(false)) {
                    static char text[WGNX_CTL_IMPORT_TEXT_MAX];
                    u32 state = WGNX_CTL_IMPORT_FAILED;
                    std::snprintf(text, sizeof text, "wireguard-nx isn't running.");
                    if (g_open) {
                        const Result rc = Call([&] {
                            return serviceDispatchOut(&g_session, 8, state, .buffer_attrs = {SfBufferAttr_HipcMapAlias | SfBufferAttr_Out},
                                                      .buffers = {{text, sizeof text}});
                        });
                        text[sizeof text - 1] = 0;
                        if (R_FAILED(rc)) {
                            state = WGNX_CTL_IMPORT_FAILED;
                            std::snprintf(text, sizeof text, "This wireguard-nx is too old for it: update it.");
                        }
                    }
                    mutexLock(&g_mutex);
                    std::snprintf(g_import_url, sizeof g_import_url, "%s", text);
                    mutexUnlock(&g_mutex);
                    g_import_start_state = state;
                    g_import_start_done = true;
                }
                Refresh();
                if (paused >= 0) g_pause_pending = false;
                // About twice a second, or at once when asked.
                waitSingle(waiterForUEvent(&g_wake), 500'000'000ull);
            }
            Close();
        }

        void Wake() { ueventSignal(&g_wake); }

        void Start() {
            ueventCreate(&g_wake, true);
            mutexInit(&g_mutex);
            g_started = R_SUCCEEDED(threadCreate(&g_thread, Main, nullptr, nullptr, 0x4000, 0x2C, -2)) && R_SUCCEEDED(threadStart(&g_thread));
            // A moment for the first answer, so the panel opens with it.
            for (int i = 0; i < 30 && g_started; i++) {
                mutexLock(&g_mutex);
                const bool valid = g_snap.valid;
                mutexUnlock(&g_mutex);
                if (valid) break;
                svcSleepThread(10'000'000);
            }
        }

        void Finish() {
            if (!g_started) return;
            g_quit = true;
            Wake();
            // A request the sysmodule never answers would block forever:
            // then leave the thread to the process's exit.
            if (R_SUCCEEDED(waitSingleHandle(g_thread.handle, 1'000'000'000ull))) threadClose(&g_thread);
        }

        Snapshot Get() {
            mutexLock(&g_mutex);
            const Snapshot s = g_snap;
            mutexUnlock(&g_mutex);
            return s;
        }

        // How long the current request has waited for an answer.
        u64 BusySeconds() {
            const u64 since = g_call_since;
            return since ? armTicksToNs(armGetSystemTick() - since) / 1'000'000'000ull : 0;
        }

    }

    bool g_have_ctl = false;
    bool g_valid = false;  // ctl::Snapshot::valid
    WgnxCtlStatus g_status = {};
    bool g_status_ok = false;

    // ---- stop and start ------------------------------------------------------

    // Stop asks the sysmodule to end itself (wgnx:ctl Stop): it refuses
    // whenever exiting could disturb the console or an app. Start launches it
    // through pm. Neither touches its boot flag.
    constexpr u64 SysmoduleProgramId = 0x4200000000005747;
    constexpr const char DisabledPath[] = "sdmc:/config/wireguard-nx/disabled";
    // Our system tick, so the sysmodule's crash guard knows this start isn't
    // a boot.
    constexpr const char StartRequestedPath[] = "sdmc:/config/wireguard-nx/start_requested";

    bool SysmoduleRunning() {
        u64 pid = 0;
        return R_SUCCEEDED(pmdmntGetProcessId(&pid, SysmoduleProgramId)) && pid != 0;
    }

    enum class Phase {
        Idle,
        Stopping,  // the Stop request is under way (on the ctl thread)
        Exiting,   // accepted; waiting for the process and its service to go
        Starting,  // running, but its service isn't there yet
    };
    Phase g_phase = Phase::Idle;
    u64 g_phase_since = 0;  // system tick
    bool g_we_started = false;
    char g_msg[2][64] = {};  // the outcome of the last stop or start
    bool g_msg_problem = false;  // drawn in red

    void SetPhase(Phase p) {
        g_phase = p;
        g_phase_since = armGetSystemTick();
    }

    u64 PhaseSeconds() { return armTicksToNs(armGetSystemTick() - g_phase_since) / 1'000'000'000ull; }

    // A stop or start that didn't happen (shown in red).
    void Say(const char *first, const char *second = "") {
        std::memset(g_msg, 0, sizeof g_msg);  // see DrawMessage
        std::snprintf(g_msg[0], sizeof g_msg[0], "%s", first);
        std::snprintf(g_msg[1], sizeof g_msg[1], "%s", second);
        g_msg_problem = true;
    }

    // Progress or success.
    void Note(const char *first, const char *second = "") {
        Say(first, second);
        g_msg_problem = false;
    }

    // Stop can take a few seconds (it waits for the engine and the system);
    // the ctl thread sends it while the overlay keeps drawing.
    void BeginStop() {
        if (!g_have_ctl || g_phase != Phase::Idle) return;
        ctl::g_stop_done = false;
        ctl::g_stop = true;
        ctl::Wake();
        Note("");
        SetPhase(Phase::Stopping);
    }

    void FinishStop() {
        SetPhase(Phase::Idle);
        // A failed request most likely means it exited before replying.
        if (R_FAILED(ctl::g_stop_rc) || ctl::g_stop_code == WGNX_CTL_STOP_OK) {
            ctl::g_wanted = false;
            ctl::Wake();
            g_have_ctl = g_status_ok = false;
            SetPhase(Phase::Exiting);
            return;
        }
        switch (ctl::g_stop_code) {
            case WGNX_CTL_STOP_HOMEBREW:
                Say("Close homebrew apps first: they have", "connections through wireguard-nx.");
                break;
            case WGNX_CTL_STOP_BUSY:
                Say("Busy (sleep, wake or setting up).", "Try again in a moment.");
                break;
            default:
                Say("Couldn't stop cleanly. It stays idle", "until the console restarts.");
                break;
        }
    }

    bool FileExists(const char *path) {
        bool found = false;
        tsl::hlp::doWithSDCardHandle([&] {
            if (FILE *f = std::fopen(path, "r")) {
                found = true;
                std::fclose(f);
            }
        });
        return found;
    }

    void StartSysmodule() {
        if (g_phase != Phase::Idle) return;
        if (SysmoduleRunning()) {
            SetPhase(Phase::Starting);
            return;
        }
        if (FileExists(DisabledPath)) {
            Say("config/wireguard-nx/disabled keeps it off.", "Delete that file to start it.");
            return;
        }
        tsl::hlp::doWithSDCardHandle([] {
            if (FILE *f = std::fopen(StartRequestedPath, "w")) {
                char tick[24];  // snprintf, not fprintf: that would add 17 KB
                std::snprintf(tick, sizeof tick, "%llu\n", static_cast<unsigned long long>(armGetSystemTick()));
                std::fputs(tick, f);
                std::fclose(f);
            }
        });
        Result rc = 0;
        tsl::hlp::doWithSmSession([&rc] { rc = pmshellInitialize(); });  // see ctl::Main
        if (R_SUCCEEDED(rc)) {
            const NcmProgramLocation loc = {.program_id = SysmoduleProgramId, .storageID = NcmStorageId_None};
            u64 pid = 0;
            rc = pmshellLaunchProgram(0, &loc, &pid);
            pmshellExit();
        }
        if (R_FAILED(rc)) {
            tsl::hlp::doWithSDCardHandle([] { std::remove(StartRequestedPath); });
            if (SysmoduleRunning()) {  // started by someone else meanwhile
                SetPhase(Phase::Starting);
                return;
            }
            char line[64];
            std::snprintf(line, sizeof line, "Couldn't start it (error 0x%x).", rc);
            Say(line, "Restarting the console starts it.");
            return;
        }
        Note("");
        g_we_started = true;
        SetPhase(Phase::Starting);
    }

    // ---- state shared with the drawers -------------------------------------

    // Why the sysmodule isn't running, read from the SD card when the overlay
    // opens (the crash guard's file, the kill switch, or a missing boot flag).
    constexpr const char CrashedPath[] = "sdmc:/config/wireguard-nx/crashed";
    constexpr const char Boot2Path[] = "sdmc:/atmosphere/contents/4200000000005747/flags/boot2.flag";
    char g_crashed[160] = {};   // first line of the crash guard's reason
    char g_not_started[200] = {};  // why it declined to start (too little memory)
    bool g_no_boot_flag = false;
    bool g_disabled = false;
    char g_fw_too_new[16] = {};  // the console's firmware, if this build can't run on it
    char g_fw_max[16] = {};      // what it runs on, e.g. "23.x"

    // Same test as our patched libstratosphere's (hos_version_api.cpp): a
    // newer minor or micro version is fine, a newer major one aborts the
    // sysmodule.
    void CheckFirmware() {
        constexpr u32 MaxMajor = (ATMOSPHERE_TARGET_FIRMWARE_MAX >> 24) & 0xFF;
        g_fw_too_new[0] = 0;
        std::snprintf(g_fw_max, sizeof g_fw_max, "%u.x", MaxMajor);
        SetSysFirmwareVersion fw = {};
        if (R_FAILED(setsysGetFirmwareVersion(&fw))) return;
        if (fw.major > MaxMajor)
            std::snprintf(g_fw_too_new, sizeof g_fw_too_new, "%u.%u.%u", fw.major, fw.minor, fw.micro);
    }

    void ReadWhyNotRunning() {
        CheckFirmware();
        tsl::hlp::doWithSDCardHandle([] {
            g_crashed[0] = 0;
            if (FILE *f = std::fopen(CrashedPath, "r")) {
                if (!std::fgets(g_crashed, sizeof g_crashed, f) || !g_crashed[0]) std::snprintf(g_crashed, sizeof g_crashed, "repeated failures");
                g_crashed[std::strcspn(g_crashed, "\r\n")] = 0;
                std::fclose(f);
            }
            g_not_started[0] = 0;
            if (FILE *f = std::fopen("sdmc:/config/wireguard-nx/not_started", "r")) {
                if (std::fgets(g_not_started, sizeof g_not_started, f)) g_not_started[std::strcspn(g_not_started, "\r\n")] = 0;
                std::fclose(f);
            }
            FILE *b = std::fopen(Boot2Path, "r");
            g_no_boot_flag = b == nullptr;
            if (b) std::fclose(b);
            FILE *d = std::fopen(DisabledPath, "r");
            g_disabled = d != nullptr;
            if (d) std::fclose(d);
        });
    }

    // Clears the crash guard and starts wireguard-nx again.
    void TurnBackOn() {
        tsl::hlp::doWithSDCardHandle([] {
            for (const char *p : {CrashedPath, "sdmc:/config/wireguard-nx/starting", "sdmc:/config/wireguard-nx/sleep_failures",
                                  "sdmc:/config/wireguard-nx/sleeping"}) {
                std::remove(p);
            }
        });
        g_crashed[0] = 0;
        StartSysmodule();
    }

    // Moves the stop/start phases along (twice a second).
    void Poll() {
        switch (g_phase) {
            case Phase::Stopping:
                if (ctl::g_stop_done) FinishStop();
                break;
            case Phase::Exiting:
                // Gone from pm and from sm: a new instance can register again.
                if (!SysmoduleRunning() && !ServiceExists(WGNX_CTL_SERVICE)) {
                    ctl::g_wanted = true;
                    SetPhase(Phase::Idle);
                    ReadWhyNotRunning();
                    Note("Stopped. It starts again at the next boot.");
                } else if (PhaseSeconds() >= 10) {
                    Note("Still stopping...");
                }
                break;
            case Phase::Starting:
                if (!SysmoduleRunning()) {
                    SetPhase(Phase::Idle);
                    ReadWhyNotRunning();
                    if (g_we_started && g_fw_too_new[0]) {
                        char line[64];
                        std::snprintf(line, sizeof line, "It can't run on firmware %s.", g_fw_too_new);
                        Say(line, "Update wireguard-nx.");
                    } else if (g_we_started) {
                        Say("It stopped right away. See", "config/wireguard-nx/sysmodule.log.");
                    }
                    g_we_started = false;
                } else if (g_have_ctl) {  // the ctl thread opens the session
                    SetPhase(Phase::Idle);
                    g_we_started = false;
                }
                break;
            case Phase::Idle:
                // Running without its service: starting up (it waits for the
                // network first), or a stale session to an old instance.
                if (!g_have_ctl && SysmoduleRunning()) SetPhase(Phase::Starting);
                break;
        }
    }

    char g_last_error[192] = {};
    char g_conf_name[WGNX_CTL_CONF_NAME_MAX] = {};
    char g_public_key[WGNX_CTL_KEY_MAX] = {};
    // Add config: the page's address (or why it didn't open) and state,
    // then its latest state and line while it's open.
    enum class ImportPhase { Off, Opening, Open, Done };
    ImportPhase g_import_phase = ImportPhase::Off;
    u32 g_import_state = WGNX_CTL_IMPORT_OFF;
    char g_import_url[WGNX_CTL_IMPORT_TEXT_MAX] = {};
    char g_import_text[WGNX_CTL_IMPORT_TEXT_MAX] = {};
    // Its QR code (version 6 at most: the address is under 40 characters).
    constexpr int QrMaxVersion = 6;
    uint8_t g_qr[qrcodegen_BUFFER_LEN_FOR_VERSION(QrMaxVersion)];
    uint8_t g_qr_tmp[qrcodegen_BUFFER_LEN_FOR_VERSION(QrMaxVersion)];
    bool g_qr_ok = false;
    WgnxPeerInfo g_peers[WGNX_CTL_MAX_PEERS] = {};
    u32 g_peer_count = 0;  // configured; the first (up to WGNX_CTL_MAX_PEERS) are in g_peers
    u32 g_peers_shown = 0;  // how many are in g_peers
    u8 g_by_name[WGNX_CTL_MAX_PEERS] = {};  // g_peers indices in name order

    void CtlSetPaused(bool paused) {
        if (!g_have_ctl || g_phase != Phase::Idle) return;
        ctl::g_pause_pending = true;
        ctl::g_set_paused = paused;
        ctl::Wake();
    }

    // Asks the sysmodule to switch to another .conf; the outcome lands in
    // the message drawer (see Poll).
    void CtlSetConf(const char *name) {
        if (!g_have_ctl || g_phase != Phase::Idle) return;
        mutexLock(&ctl::g_mutex);
        std::snprintf(ctl::g_conf_to_set, sizeof ctl::g_conf_to_set, "%s", name);
        mutexUnlock(&ctl::g_mutex);
        ctl::g_set_conf_done = false;
        ctl::g_set_conf = true;
        ctl::Wake();
        Note("Switching...");
    }

    void FinishSetConf() {
        ctl::g_set_conf_done = false;
        char line[96];
        if (R_FAILED(ctl::g_set_conf_rc)) {
            Say("No answer from wireguard-nx.", "Try again in a moment.");
            return;
        }
        switch (ctl::g_set_conf_code) {
            case WGNX_CTL_CONF_OK:
                std::snprintf(line, sizeof line, "Switched to %s.", ctl::g_conf_set);
                Note(line);
                break;
            case WGNX_CTL_CONF_NOT_FOUND:
                std::snprintf(line, sizeof line, "%s: not found.", ctl::g_conf_set);
                Say(line);
                break;
            case WGNX_CTL_CONF_INVALID:
                std::snprintf(line, sizeof line, "%s doesn't load:", ctl::g_conf_set);
                Say(line, "see the status above.");
                break;
            default:
                Say("Busy; try again in a moment.");
                break;
        }
    }

    // Takes the ctl thread's latest answers.
    void Refresh() {
        const ctl::Snapshot s = ctl::Get();
        g_valid = s.valid;
        g_have_ctl = s.have && g_phase != Phase::Exiting;
        g_status_ok = s.status_ok && g_have_ctl;
        g_status = s.status;
        std::memcpy(g_peers, s.peers, sizeof g_peers);
        g_peer_count = s.peer_count;
        g_peers_shown = std::min<u32>(g_peer_count, WGNX_CTL_MAX_PEERS);
        for (u32 i = 0; i < g_peers_shown; i++) g_by_name[i] = static_cast<u8>(i);
        // Listed by name, so rows stay put as traffic moves between peers.
        std::sort(g_by_name, g_by_name + g_peers_shown, [](u8 a, u8 b) { return std::strcmp(g_peers[a].name, g_peers[b].name) < 0; });
        std::snprintf(g_last_error, sizeof g_last_error, "%s", s.last_error);
        std::snprintf(g_conf_name, sizeof g_conf_name, "%s", s.conf_name);
        std::snprintf(g_public_key, sizeof g_public_key, "%s", s.public_key);
        if (ctl::g_set_conf_done) FinishSetConf();
        if (ctl::g_import_start_done.exchange(false)) {
            mutexLock(&ctl::g_mutex);
            std::snprintf(g_import_url, sizeof g_import_url, "%s", ctl::g_import_url);
            mutexUnlock(&ctl::g_mutex);
            g_import_state = ctl::g_import_start_state;
            g_import_text[0] = 0;
            g_import_phase = g_import_state == WGNX_CTL_IMPORT_WAITING ? ImportPhase::Open : ImportPhase::Done;
            g_qr_ok = g_import_phase == ImportPhase::Open &&
                      qrcodegen_encodeText(g_import_url, g_qr_tmp, g_qr, qrcodegen_Ecc_MEDIUM, qrcodegen_VERSION_MIN, QrMaxVersion,
                                           qrcodegen_Mask_AUTO, true);
        } else if (g_import_phase == ImportPhase::Open && s.status_ok) {
            g_import_state = s.import_state;
            std::snprintf(g_import_text, sizeof g_import_text, "%s", s.import_text);
            if (g_import_state != WGNX_CTL_IMPORT_WAITING) g_import_phase = ImportPhase::Done;
        }
    }

    // "12 s ago", "4 min ago", "2 h ago".
    void Ago(u32 secs, char *out, size_t cap) {
        if (secs < 60) std::snprintf(out, cap, "%u s ago", secs);
        else if (secs < 3600) std::snprintf(out, cap, "%u min ago", secs / 60);
        else if (secs < 86400) std::snprintf(out, cap, "%u h ago", secs / 3600);
        else std::snprintf(out, cap, "%u d ago", secs / 86400);
    }

    // "1.2 MB", "340 KB", "12 B".
    void Bytes(u64 n, char *out, size_t cap) {
        if (n >= 1'000'000'000) std::snprintf(out, cap, "%llu.%llu GB", static_cast<unsigned long long>(n / 1'000'000'000), static_cast<unsigned long long>(n / 100'000'000 % 10));
        else if (n >= 1'000'000) std::snprintf(out, cap, "%llu.%llu MB", static_cast<unsigned long long>(n / 1'000'000), static_cast<unsigned long long>(n / 100'000 % 10));
        else if (n >= 1000) std::snprintf(out, cap, "%llu KB", static_cast<unsigned long long>(n / 1000));
        else std::snprintf(out, cap, "%llu B", static_cast<unsigned long long>(n));
    }

    // ---- drawing ------------------------------------------------------------

    // Tesla's CustomDrawer, kept inside its list: Tesla's sets the clip to
    // the drawer's own bounds, replacing the list's, so a drawer partly
    // scrolled out of the list drew over the header or the footer.
    class Drawer : public tsl::elm::Element {
        public:
            using Func = void (*)(tsl::gfx::Renderer *, s32 x, s32 y, s32 w, s32 h);
            explicit Drawer(Func f) : m_func(f) {}

            void draw(tsl::gfx::Renderer *r) override {
                s32 top = getTopBound(), bottom = getBottomBound();
                if (Element *list = getParent()) {
                    top = std::max(top, list->getTopBound());
                    bottom = std::min(bottom, list->getBottomBound());
                }
                if (bottom <= top) return;
                r->enableScissoring(getX(), top, getWidth(), bottom - top);
                m_func(r, ELEMENT_BOUNDS(this));
                r->disableScissoring();
            }

            void layout(u16, u16, u16, u16) override {}

        private:
            Func m_func;
    };

    constexpr tsl::Color White{0xF, 0xF, 0xF, 0xF};
    constexpr tsl::Color Black{0x0, 0x0, 0x0, 0xF};
    constexpr tsl::Color Grey{0xA, 0xA, 0xA, 0xF};
    constexpr tsl::Color Green{0x4, 0xE, 0x6, 0xF};
    constexpr tsl::Color Yellow{0xF, 0xC, 0x3, 0xF};
    constexpr tsl::Color Blue{0x5, 0xA, 0xF, 0xF};
    constexpr tsl::Color Red{0xF, 0x5, 0x5, 0xF};

    // Draws text over `max` lines at most (broken at a space, about `cols`
    // characters each; the rest is cut with "..."). Returns the lines used.
    int DrawLines(tsl::gfx::Renderer *r, const char *text, s32 x, s32 y, u32 size, tsl::Color c, size_t cols, int max) {
        char line[96];
        cols = std::min(cols, sizeof line - 1);
        int n = 0;
        while (*text && n < max) {
            size_t cut = std::strlen(text);
            if (n == max - 1 && cut > cols) {
                // The last line, and the rest doesn't fit.
                std::snprintf(line, sizeof line, "%.*s...", static_cast<int>(cols - 3), text);
                text += cut;
            } else {
                if (cut > cols) {
                    cut = cols;
                    while (cut > 0 && text[cut] != ' ') cut--;
                    if (cut == 0) cut = cols;
                }
                std::snprintf(line, sizeof line, "%.*s", static_cast<int>(cut), text);
                text += cut + (text[cut] == ' ');
            }
            r->drawString(line, false, x, y + n * static_cast<s32>(size + 3), size, r->a(c));  // see DrawMessage
            n++;
        }
        return n;
    }

    void DrawTwoLines(tsl::gfx::Renderer *r, const char *text, s32 x, s32 y, u32 size, tsl::Color c, size_t cols) {
        DrawLines(r, text, x, y, size, c, cols, 2);
    }

    s32 TextWidth(tsl::gfx::Renderer *r, const char *text, u32 size) {
        return static_cast<s32>(r->drawString(text, false, 0, 0, size, tsl::style::color::ColorTransparent).first);
    }

    // `text` into `out`, cut short with "..." to fit `w` pixels.
    void Fit(tsl::gfx::Renderer *r, const char *text, u32 size, s32 w, char *out, size_t cap) {
        std::snprintf(out, cap, "%s", text);
        for (size_t n = std::strlen(out); n > 0 && TextWidth(r, out, size) > w; n--) {
            std::snprintf(out, cap, "%.*s...", static_cast<int>(n - 1), text);
        }
    }

    // A peer's state in a few words: when it last handshook, or why not.
    void PeerState(const WgnxPeerInfo &p, char *out, size_t cap) {
        if (p.last_handshake_s != UINT32_MAX) {
            Ago(p.last_handshake_s, out, cap);
        } else if (p.flags & WGNX_PEER_RESOLVING) {
            std::snprintf(out, cap, "Looking up its name...");
        } else if (!p.endpoint_port && (p.flags & WGNX_PEER_ENDPOINT_NAME)) {
            std::snprintf(out, cap, "Name not found");
        } else if (!p.endpoint_port) {
            // No Endpoint: only it can start the connection.
            std::snprintf(out, cap, "Waits for it to connect");
        } else if (p.handshakes_unanswered >= 2) {
            std::snprintf(out, cap, "No answer (%u tries)", p.handshakes_unanswered);
        } else {
            std::snprintf(out, cap, "Not connected yet");
        }
    }

    // A private address (10/8, 172.16/12, 192.168/16, 169.254/16): only
    // reachable from the network it's on.
    bool IsPrivate(const u8 *ip) {
        return ip[0] == 10 || (ip[0] == 172 && (ip[1] & 0xF0) == 16) || (ip[0] == 192 && ip[1] == 168) || (ip[0] == 169 && ip[1] == 254);
    }

    // A peer's endpoint is a private address, and the console isn't on a
    // network that holds it (it's away from home): it can't be reached.
    // False while the console's network is unknown.
    bool EndpointUnreachable(const WgnxPeerInfo &p) {
        if (!p.endpoint_port || !IsPrivate(p.endpoint_ip) || g_status.lan_prefix == 0) return false;
        u32 ep = 0, lan = 0;
        for (int i = 0; i < 4; i++) {
            ep = ep << 8 | p.endpoint_ip[i];
            lan = lan << 8 | g_status.lan_ipv4[i];
        }
        const u32 mask = g_status.lan_prefix >= 32 ? ~0u : ~(~0u >> g_status.lan_prefix);
        return (ep & mask) != (lan & mask);
    }

    // While no peer has answered: why the first one hasn't, when that can
    // be told, in up to 4 lines for DrawLines.
    bool NoAnswerHint(char *out, size_t cap) {
        for (u32 i = 0; i < g_peers_shown; i++) {
            const WgnxPeerInfo &p = g_peers[i];
            if (p.last_handshake_s != UINT32_MAX) continue;
            char ep[24];
            std::snprintf(ep, sizeof ep, "%u.%u.%u.%u", p.endpoint_ip[0], p.endpoint_ip[1], p.endpoint_ip[2], p.endpoint_ip[3]);
            if (EndpointUnreachable(p)) {
                std::snprintf(out, cap, "The Endpoint in your config, %s, is a home-network address: it only works at home. "
                              "Change it to your home's public IP or DDNS name.", ep);
                return true;
            }
            if (p.endpoint_port && p.handshakes_unanswered >= 2) {
                // A WireGuard server ignores what it can't accept, so these
                // all look the same from here. With AmneziaWG, settings that
                // differ from the server's do too.
                // The key itself is too long to read here: Public key shows it.
                if (g_status.flags & WGNX_CTL_FLAG_AMNEZIA)
                    std::snprintf(out, cap, "Your server (%s:%u) isn't answering. Check its port is forwarded, it has this "
                                  "Switch's key (see Public key), and your AmneziaWG settings (Jc, S1, H1...) match it.", ep, p.endpoint_port);
                else
                    std::snprintf(out, cap, "Your server (%s:%u) isn't answering. Check its port is forwarded to it, "
                                  "and that it has this Switch's key (see Public key below).", ep, p.endpoint_port);
                return true;
            }
        }
        return false;
    }

    // Green: a session; yellow: had one; grey: never.
    tsl::Color StateColor(const WgnxPeerInfo &p) {
        if (p.flags & WGNX_PEER_SESSION) return Green;
        return p.last_handshake_s != UINT32_MAX ? Yellow : Grey;
    }

    // No internet connection (not while paused or stopping: then it's moot).
    bool Offline() {
        return (g_status.flags & WGNX_CTL_FLAG_OFFLINE) && g_status.state != WGNX_CTL_PAUSED && g_status.state != WGNX_CTL_STOPPING;
    }

    // Its engine loop hasn't run for a while (short pauses are normal: a
    // DNS lookup or an SD card write can take a few seconds).
    bool Stalled() { return g_status.engine_stalled_s >= 10; }

    void DrawStatus(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        const char *state = "Not running";
        tsl::Color color = Red;
        if (g_phase == Phase::Stopping || g_phase == Phase::Exiting) {
            r->drawString("Stopping...", false, x + 20, y + 40, 30, r->a(Grey));
            return;
        }
        // The sysmodule hasn't answered a request: it's busy or stuck.
        if (const u64 busy = ctl::BusySeconds(); busy >= 2) {
            char since[64];
            std::snprintf(since, sizeof since, "No reply from wireguard-nx for %llu seconds.", static_cast<unsigned long long>(busy));
            r->drawString("Not responding", false, x + 20, y + 40, 30, r->a(Red));
            r->drawString(since, false, x + 20, y + 75, 17, r->a(Grey));
            r->drawString("Restart the console if this continues.", false, x + 20, y + 100, 17, r->a(Grey));
            return;
        }
        if (!g_valid) {
            r->drawString("Checking...", false, x + 20, y + 40, 30, r->a(Grey));
            return;
        }
        if (g_phase == Phase::Starting) {
            r->drawString("Starting...", false, x + 20, y + 40, 30, r->a(Blue));
            r->drawString("The sysmodule is running and waits for", false, x + 20, y + 75, 17, r->a(Grey));
            r->drawString("the network before it can be reached.", false, x + 20, y + 100, 17, r->a(Grey));
            return;
        }
        if (g_status_ok) {
            switch (g_status.state) {
                case WGNX_CTL_STARTING:    state = "Starting...";   color = Blue;   break;
                case WGNX_CTL_CONNECTING:  state = "Connecting..."; color = Blue;   break;
                case WGNX_CTL_CONNECTED:   state = g_status.peers_up ? "Connected" : "Idle"; color = g_status.peers_up ? Green : Yellow; break;
                case WGNX_CTL_PAUSED:      state = "Paused";        color = Grey;   break;
                case WGNX_CTL_STOPPING:    state = "Stopping...";   color = Grey;   break;
            }
            if ((g_status.flags & WGNX_CTL_FLAG_CONF_ERROR) && g_status.state != WGNX_CTL_PAUSED && g_status.state != WGNX_CTL_STOPPING) {
                state = (g_status.flags & WGNX_CTL_FLAG_CONF_MISSING) ? "No config" : "Config error";
                color = Red;
            }
            if (Offline()) {
                state = "Offline";
                color = Grey;
            } else if (Stalled()) {
                state = "Not responding";
                color = Red;
            }
        }
        r->drawString(state, false, x + 20, y + 40, 30, r->a(color));
        char line[128];
        if (!g_status_ok) {
            if (g_fw_too_new[0]) {
                // Checked first: nothing else can apply, it never got to run.
                std::snprintf(line, sizeof line, "This version runs on firmware up to %s,", g_fw_max);
                r->drawString(line, false, x + 20, y + 75, 17, r->a(Grey));
                std::snprintf(line, sizeof line, "not %s. Update wireguard-nx.", g_fw_too_new);
                r->drawString(line, false, x + 20, y + 100, 17, r->a(Grey));
            } else if (g_crashed[0]) {
                // "wireguard-nx stopped itself: <why>." -> show the reason.
                const char *why = std::strstr(g_crashed, ": ");
                why = why ? why + 2 : g_crashed;
                r->drawString("It turned itself off after failures:", false, x + 20, y + 75, 17, r->a(Grey));
                DrawTwoLines(r, why, x + 20, y + 98, 15, Grey, 40);
            } else if (g_not_started[0]) {
                // "Too little system memory: other sysmodules leave N KB free ..."
                r->drawString("It didn't start: too little system memory.", false, x + 20, y + 75, 17, r->a(Grey));
                r->drawString("Other sysmodules use the rest; turn one off.", false, x + 20, y + 100, 17, r->a(Grey));
            } else if (g_disabled) {
                r->drawString("config/wireguard-nx/disabled keeps it off.", false, x + 20, y + 75, 17, r->a(Grey));
                r->drawString("Delete that file to start it.", false, x + 20, y + 100, 17, r->a(Grey));
            } else if (g_no_boot_flag) {
                r->drawString("The wireguard-nx sysmodule isn't running,", false, x + 20, y + 75, 17, r->a(Grey));
                r->drawString("and its boot setting in Sysmodules is off.", false, x + 20, y + 100, 17, r->a(Grey));
            } else {
                r->drawString("The wireguard-nx sysmodule isn't running.", false, x + 20, y + 75, 17, r->a(Grey));
                r->drawString("It starts at boot, or with Start below.", false, x + 20, y + 100, 17, r->a(Grey));
            }
            return;
        }
        if (Offline()) {
            r->drawString("No internet connection.", false, x + 20, y + 75, 17, r->a(Grey));
            r->drawString("It reconnects once the Switch is back online.", false, x + 20, y + 102, 17, r->a(Grey));
            return;
        }
        if ((g_status.flags & WGNX_CTL_FLAG_CONF_ERROR) && g_status.state != WGNX_CTL_PAUSED) {
            // "wg0.conf: line 12: PublicKey: not a valid key"
            const int n = DrawLines(r, g_last_error[0] ? g_last_error : "The .conf didn't load.", x + 20, y + 75, 15, White, 46, 3);
            // A missing one's message already says what to do.
            if (!(g_status.flags & WGNX_CTL_FLAG_CONF_MISSING))
                r->drawString("Send a fresh one with Add config below.", false, x + 20, y + 75 + n * 18 + 6, 15, r->a(Grey));
            return;
        }
        if (Stalled()) {
            // It answers, but its engine loop hasn't run: it can't connect.
            std::snprintf(line, sizeof line, "It has made no progress for %u seconds.", g_status.engine_stalled_s);
            r->drawString(line, false, x + 20, y + 75, 17, r->a(Grey));
            r->drawString("Restart the console if this continues.", false, x + 20, y + 102, 17, r->a(Grey));
            return;
        }
        // Our address only while it's usable (it stays known while paused).
        s32 ly = y + 75;
        const u8 *ip = g_status.ipv4;
        if (ip[0] && g_status.state == WGNX_CTL_CONNECTED) {
            std::snprintf(line, sizeof line, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
            r->drawString(line, false, x + 20, ly, 20, r->a(White));
            ly += 27;
        }
        // While connecting, why it can't when that's known (it takes the
        // place of the line below): a failed Endpoint lookup says it all;
        // then why no peer answers.
        if (g_status.state == WGNX_CTL_CONNECTING) {
            static constexpr size_t LookupLen = sizeof WGNX_CTL_LOOKUP_FAILED - 1;
            char hint[200];
            const char *why = std::strncmp(g_last_error, WGNX_CTL_LOOKUP_FAILED, LookupLen) == 0 ? g_last_error
                            : NoAnswerHint(hint, sizeof hint) ? hint : nullptr;
            if (why) {
                DrawLines(r, why, x + 20, ly, 15, White, 46, 4);
                return;
            }
        }
        if (g_status.state == WGNX_CTL_CONNECTED && g_status.peers_up == 0) {
            // No handshake for 3 minutes: normal when nothing uses the
            // tunnel and there's no PersistentKeepalive.
            std::snprintf(line, sizeof line, "It reconnects when an app uses the tunnel.");
        } else if (g_status.state == WGNX_CTL_CONNECTED) {
            std::snprintf(line, sizeof line, "%u of %u peer%s up", g_status.peers_up, g_status.peers, g_status.peers == 1 ? "" : "s");
        } else if (g_status.state == WGNX_CTL_CONNECTING && g_status.peers == 1) {
            std::snprintf(line, sizeof line, "Trying to reach your server...");
        } else if (g_status.state == WGNX_CTL_CONNECTING) {
            std::snprintf(line, sizeof line, g_status.peers ? "Trying to reach %u peers..." : "The config has no [Peer] section.", g_status.peers);
        } else {
            std::snprintf(line, sizeof line, "%u peer%s", g_status.peers, g_status.peers == 1 ? "" : "s");
        }
        r->drawString(line, false, x + 20, ly, 17, r->a(Grey));
        ly += 28;
        if (g_last_error[0] && g_status.state != WGNX_CTL_CONNECTED && g_status.state != WGNX_CTL_PAUSED) {
            char error[sizeof g_last_error + 16];
            std::snprintf(error, sizeof error, "Last error: %s", g_last_error);
            DrawTwoLines(r, error, x + 20, ly, 15, Grey, 46);
        }
    }

    // What's active, and the memory line.
    void DrawInfo(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        s32 ty = y + 30;
        auto line = [&](const char *text, tsl::Color c) {
            r->drawString(text, false, x + 20, ty, 17, r->a(c));
            ty += 28;
        };
        if (!g_status_ok) return;
        if (g_status.flags & WGNX_CTL_FLAG_MITM) line("Homebrew apps reach tunnel addresses.", White);
        if (g_status.flags & WGNX_CTL_FLAG_HOSTS) line("Peer names resolve (e.g. in Moonlight).", White);
        if (g_status.state == WGNX_CTL_PAUSED) line("Paused: tunnel connections fail until resumed.", Grey);
        if (g_status.memory_kb) {
            char mem[96];
            std::snprintf(mem, sizeof mem, "Memory: %u.%u MB. System free: %u.%u MB.", g_status.memory_kb / 1024,
                          g_status.memory_kb % 1024 * 10 / 1024, g_status.system_free_kb / 1024, g_status.system_free_kb % 1024 * 10 / 1024);
            // Little left for other modules: say so (it can crash the console).
            line(mem, g_status.system_free_kb < WGNX_CTL_LOW_SYSTEM_FREE_KB ? Red : Grey);
        }
    }

    // The outcome of the last stop or start.
    void DrawMessage(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        const tsl::Color c = g_msg_problem ? Red : White;
        // Never an empty string: Tesla's drawString reads one character past
        // its end before checking, so "" would draw whatever follows it.
        if (g_msg[0][0]) r->drawString(g_msg[0], false, x + 20, y + 22, 15, r->a(c));
        if (g_msg[1][0]) r->drawString(g_msg[1], false, x + 20, y + 42, 15, r->a(c));
    }

    void DrawTip(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        r->drawString("Stop ends wireguard-nx until the next boot.", false, x + 20, y + 25, 15, r->a(Grey));
        r->drawString("To keep it off, turn off its boot setting", false, x + 20, y + 47, 15, r->a(Grey));
        r->drawString("in Sysmodules.", false, x + 20, y + 69, 15, r->a(Grey));
    }

    // ---- settings -------------------------------------------------------------

    // Switches the sysmodule reads as marker files: present = off.
    constexpr const char NoNoticePath[] = "sdmc:/config/wireguard-nx/no-connect-notice";
    constexpr const char NoUpdateCheckPath[] = "sdmc:/config/wireguard-nx/no-update-check";

    bool MarkerExists(const char *path) {
        bool exists = false;
        tsl::hlp::doWithSDCardHandle([&] {
            if (FILE *f = std::fopen(path, "r")) {
                exists = true;
                std::fclose(f);
            }
        });
        return exists;
    }

    void SetMarker(const char *path, bool present) {
        tsl::hlp::doWithSDCardHandle([&] {
            if (present) {
                if (FILE *f = std::fopen(path, "w")) std::fclose(f);
            } else {
                std::remove(path);
            }
        });
    }

    // ---- GUI ----------------------------------------------------------------

    // The Connections page: every peer in use, a row each, in name order:
    // its name, and how it's reached at the right.
    // One element that scrolls itself: Tesla's lists scroll by moving focus
    // between items, and items can't safely come and go while one has it,
    // but peers come and go all the time.
    // The peer whose details page is open.
    char g_detail_name[sizeof(WgnxPeerInfo::name)] = {};

    void DrawPeer(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        const WgnxPeerInfo *p = nullptr;
        for (u32 i = 0; i < g_peers_shown; i++)
            if (std::strcmp(g_peers[i].name, g_detail_name) == 0) p = &g_peers[i];
        if (!p) {
            r->drawString("This peer is no longer in the .conf.", false, x + 20, y + 30, 17, r->a(Grey));
            return;
        }
        s32 ty = y + 30;
        auto line = [&](const char *label, const char *value, tsl::Color c) {
            r->drawString(label, false, x + 20, ty, 17, r->a(Grey));
            r->drawString(value, false, x + 20 + 150, ty, 17, r->a(c));
            ty += 30;
        };
        char v[64];
        PeerState(*p, v, sizeof v);
        line("Handshake", v, StateColor(*p));
        if (p->ipv4[0] || p->ipv4[1] || p->ipv4[2] || p->ipv4[3]) std::snprintf(v, sizeof v, "%u.%u.%u.%u", p->ipv4[0], p->ipv4[1], p->ipv4[2], p->ipv4[3]);
        else std::snprintf(v, sizeof v, "(no /32 in AllowedIPs)");
        line("Address", v, White);
        if (p->endpoint_port) {
            std::snprintf(v, sizeof v, "%u.%u.%u.%u:%u%s", p->endpoint_ip[0], p->endpoint_ip[1], p->endpoint_ip[2], p->endpoint_ip[3], p->endpoint_port,
                          EndpointUnreachable(*p)           ? " (home only)"
                          : (p->flags & WGNX_PEER_ROAMED)   ? " (moved)"
                          : (p->flags & WGNX_PEER_ENDPOINT_NAME) ? " (by name)"
                                                            : "");
        } else if (p->flags & WGNX_PEER_RESOLVING) {
            std::snprintf(v, sizeof v, "resolving its name...");
        } else {
            std::snprintf(v, sizeof v, "none: it must contact us");
        }
        line("Endpoint", v, White);
        if (p->last_rx_s != UINT32_MAX) Ago(p->last_rx_s, v, sizeof v);
        else std::snprintf(v, sizeof v, "never");
        line("Last packet", v, White);
        char rx[24], tx[24];
        Bytes(p->rx_bytes, rx, sizeof rx);
        Bytes(p->tx_bytes, tx, sizeof tx);
        std::snprintf(v, sizeof v, "%s in, %s out", rx, tx);
        line("Transfer", v, White);
        if (p->keepalive_s) std::snprintf(v, sizeof v, "every %u s", p->keepalive_s);
        else std::snprintf(v, sizeof v, "off");
        line("Keepalive", v, White);
        std::snprintf(v, sizeof v, "%u prefix%s%s", p->allowed_ips, p->allowed_ips == 1 ? "" : "es", (p->flags & WGNX_PEER_DEFAULT_ROUTE) ? " (default route)" : "");
        line("Allowed IPs", v, White);
        line("Preshared key", (p->flags & WGNX_PEER_PSK) ? "yes" : "no", White);
    }

    class PeerGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("WireGuard", g_detail_name);
                auto *list = new tsl::elm::List();
                list->addItem(new Drawer(DrawPeer), 290);
                frame->setContent(list);
                return frame;
            }

            void update() override {
                if (++m_frames % 30 != 0) return;
                Poll();
                Refresh();
            }

        private:
            u32 m_frames = 0;
    };

    // The .conf files in config/wireguard-nx, to switch between. The list
    // is built once when the page opens (Tesla's items can't come and go
    // while one has focus).
    class ConfGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("WireGuard", "Config");
                auto *list = new tsl::elm::List();
                struct Name {
                    char s[WGNX_CTL_CONF_NAME_MAX];
                };
                static Name names[16];
                int n = 0;
                tsl::hlp::doWithSDCardHandle([&] {
                    if (DIR *d = opendir("sdmc:/config/wireguard-nx")) {
                        while (dirent *e = readdir(d)) {
                            const size_t len = std::strlen(e->d_name);
                            if (n >= 16 || len < 6 || len >= WGNX_CTL_CONF_NAME_MAX || std::strcmp(e->d_name + len - 5, ".conf") != 0) continue;
                            std::snprintf(names[n++].s, WGNX_CTL_CONF_NAME_MAX, "%s", e->d_name);
                        }
                        closedir(d);
                    }
                });
                std::sort(names, names + n, [](const Name &a, const Name &b) { return std::strcmp(a.s, b.s) < 0; });
                if (n == 0) {
                    list->addItem(new tsl::elm::ListItem("No .conf files in config/wireguard-nx"));
                }
                for (int i = 0; i < n; i++) {
                    const char *name = names[i].s;
                    auto *item = new tsl::elm::ListItem(name, std::strcmp(name, g_conf_name) == 0 ? "Active" : "");
                    item->setClickListener([name](u64 keys) {
                        if (!(keys & HidNpadButton_A)) return false;
                        CtlSetConf(name);
                        tsl::goBack();
                        return true;
                    });
                    list->addItem(item);
                }
                list->addItem(new Drawer([](tsl::gfx::Renderer *r, s32 x, s32 y, s32, s32) {
                    r->drawString("Pick one to switch to it now and at every boot.", false, x + 20, y + 25, 15, r->a(Grey));
                    r->drawString("Put more .conf files in config/wireguard-nx.", false, x + 20, y + 47, 15, r->a(Grey));
                }), 70);
                frame->setContent(list);
                return frame;
            }
    };

    class PeerTable : public tsl::elm::Element {
        public:
            void draw(tsl::gfx::Renderer *r) override {
                const s32 x = getX(), y = getY(), w = getWidth(), h = getHeight();
                if (!g_status_ok) {
                    r->drawString("Not running.", false, x + 20, y + 30, 17, r->a(Grey));
                    return;
                }
                char line[160];
                if (g_peer_count > g_peers_shown) {
                    std::snprintf(line, sizeof line, "%u peers in %s; the first %u are listed.", g_peer_count, g_conf_name, g_peers_shown);
                } else {
                    std::snprintf(line, sizeof line, "Peers in %s. Press A for details.", g_conf_name[0] ? g_conf_name : "the .conf");
                }
                r->drawString(line, false, x + 20, y + 25, 15, r->a(Grey));
                r->drawString("Green: connected in the last 3 minutes.", false, x + 20, y + 47, 15, r->a(Grey));
                const u32 n = g_peers_shown;
                if (n == 0) {
                    r->drawString("No peers configured.", false, x + 20, y + 95, 17, r->a(White));
                    return;
                }
                Follow(n);
                const s32 top = y + RowsTop, visible = Visible(h);
                for (u32 row = m_top; row < n && row < m_top + static_cast<u32>(visible); row++) {
                    const WgnxPeerInfo &p = g_peers[g_by_name[row]];
                    const s32 ry = top + static_cast<s32>(row - m_top) * RowHeight;
                    if (row == m_sel) {
                        r->drawRect(x + 6, ry, w - 12, RowHeight, r->a(Selected));  // a 2-pixel border
                        r->drawRect(x + 8, ry + 2, w - 16, RowHeight - 4, r->a(Black));
                    }
                    // The path at the right, the name at the left: each has
                    // what it needs, and when both are long, half the row.
                    const s32 left = x + 20, right = x + w - 20, gap = 14;
                    const s32 half = (right - left - gap) / 2, name_w = p.name[0] ? TextWidth(r, p.name, 17) : 0;
                    char full[48], path[48];
                    PeerState(p, full, sizeof full);
                    const s32 full_w = TextWidth(r, full, 17);
                    const s32 path_w = std::min(full_w, std::max(half, right - left - gap - name_w));
                    Fit(r, full, 17, path_w, path, sizeof path);
                    const s32 room = right - path_w - gap - left;
                    const bool long_name = name_w > room, long_path = full_w > path_w;
                    if (row == m_sel) Turns(long_name, long_path);
                    if (row == m_sel && long_path && m_turn == PathTurn) {
                        Marquee(r, full, right - path_w, ry, path_w, StateColor(p));
                    } else {
                        r->drawString(path, false, right - TextWidth(r, path, 17), ry + 22, 17, r->a(StateColor(p)));
                    }
                    if (!p.name[0]) continue;
                    if (row == m_sel && long_name && m_turn == NameTurn) {
                        Marquee(r, p.name, left, ry, room, White);
                    } else {
                        char name[sizeof p.name + 4];
                        Fit(r, p.name, 17, room, name, sizeof name);
                        if (name[0] && std::strcmp(name, "...") != 0) r->drawString(name, false, x + 20, ry + 22, 17, r->a(White));  // see DrawMessage
                    }
                }
                // Where the rows on screen are in the whole list.
                if (n > static_cast<u32>(visible)) {
                    const s32 track = visible * RowHeight;
                    const s32 bar = std::max<s32>(track * visible / static_cast<s32>(n), 20);
                    const s32 at = (track - bar) * static_cast<s32>(m_top) / static_cast<s32>(n - visible);
                    r->drawRect(x + w + 10, top + at, 5, bar, r->a(tsl::style::color::ColorHandle));
                }
            }

            void layout(u16, u16, u16, u16) override {}

            tsl::elm::Element *requestFocus(tsl::elm::Element *, tsl::FocusDirection) override { return this; }

            // Not Tesla's focus look (a black box and a border round the
            // whole element): the selected row shows instead.
            void drawFocusBackground(tsl::gfx::Renderer *) override {}
            void drawHighlight(tsl::gfx::Renderer *) override {}

            // Up and down move the selection (repeating while held, as in
            // Tesla's lists); B goes back.
            bool handleInput(u64 down_keys, u64 held, const HidTouchState &, HidAnalogStickState, HidAnalogStickState) override {
                if ((down_keys & HidNpadButton_A) && g_peers_shown > 0) {
                    std::snprintf(g_detail_name, sizeof g_detail_name, "%s", g_peers[g_by_name[m_sel]].name);
                    tsl::changeTo<PeerGui>();
                    return true;
                }
                const bool up = held & HidNpadButton_AnyUp, down = held & HidNpadButton_AnyDown;
                if (up == down) {
                    m_repeat = 0;
                    return false;
                }
                if (m_repeat == 0 || (m_repeat > 20 && m_repeat % 4 == 0)) Select(static_cast<s32>(m_sel) + (up ? -1 : 1));
                m_repeat++;
                return true;
            }

        private:
            static constexpr s32 RowsTop = 66, RowHeight = 30;
            static constexpr tsl::Color Selected{0x0, 0xC, 0xF, 0xF};

            static s32 Visible(s32 h) { return std::max<s32>((h - RowsTop) / RowHeight, 1); }

            void Select(s32 row) {
                const s32 n = static_cast<s32>(g_peers_shown);
                if (n == 0) return;
                m_sel = static_cast<u32>(std::clamp(row, 0, n - 1));
                std::snprintf(m_sel_name, sizeof m_sel_name, "%s", g_peers[g_by_name[m_sel]].name);
                m_scroll = 0;
                m_wait = 0;
                m_turn = NameTurn;
            }

            // Keeps the selection on the same peer as others come and go, and
            // in view.
            void Follow(u32 n) {
                u32 found = n;
                for (u32 i = 0; i < n && m_sel_name[0]; i++) {
                    if (std::strcmp(g_peers[g_by_name[i]].name, m_sel_name) == 0) found = i;
                }
                if (found < n) m_sel = found;
                else Select(static_cast<s32>(std::min(m_sel, n - 1)));
                const u32 visible = static_cast<u32>(Visible(getHeight()));
                if (m_sel < m_top) m_top = m_sel;
                if (m_sel >= m_top + visible) m_top = m_sel - visible + 1;
                m_top = std::min(m_top, n > visible ? n - visible : 0);
            }

            // The selected row's name and path take turns to scroll when
            // both are too long, so only one moves at a time.
            void Turns(bool long_name, bool long_path) {
                const u32 turn = !long_name && long_path ? PathTurn : !long_path && long_name ? NameTurn : m_turn;
                if (turn == m_turn) return;
                m_turn = turn;
                m_scroll = m_wait = 0;
            }

            // Text too long for its place, scrolling by (like Tesla's list
            // items): still for a second and a half, then a pixel a frame;
            // then it's the other's turn.
            void Marquee(tsl::gfx::Renderer *r, const char *text, s32 x, s32 ry, s32 w, tsl::Color c) {
                const s32 loop = TextWidth(r, text, 17) + 40;
                if (m_wait < 90) {
                    m_wait++;
                } else if (++m_scroll >= loop) {
                    m_scroll = m_wait = 0;
                    m_turn = m_turn == NameTurn ? PathTurn : NameTurn;
                }
                r->enableScissoring(x, ry, w, RowHeight);
                r->drawString(text, false, x - m_scroll, ry + 22, 17, r->a(c));
                r->drawString(text, false, x - m_scroll + loop, ry + 22, 17, r->a(c));
                r->disableScissoring();
            }

            static constexpr u32 NameTurn = 0, PathTurn = 1;

            u32 m_sel = 0, m_top = 0;
            char m_sel_name[sizeof(WgnxPeerInfo::name)] = {};
            s32 m_scroll = 0, m_wait = 0;
            u32 m_turn = NameTurn;
            u32 m_repeat = 0;
    };

    class PeersGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("WireGuard", "Connections");
                frame->setContent(new PeerTable());
                return frame;
            }

            void update() override {
                if (++m_frames % 30 != 0) return;
                Poll();
                Refresh();
            }

        private:
            u32 m_frames = 0;
    };

    // Add config: a QR code and address for a page on the console's own
    // network, where a phone or computer can send the Switch a .conf.
    void DrawImport(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        if (g_import_phase == ImportPhase::Opening || g_import_phase == ImportPhase::Off) {
            r->drawString("Opening...", false, x + 20, y + 35, 20, r->a(Grey));
            return;
        }
        if (g_import_phase == ImportPhase::Done) {
            const bool saved = g_import_state == WGNX_CTL_IMPORT_SAVED;
            r->drawString(saved ? "Config added" : "Add config closed", false, x + 20, y + 40, 26, r->a(saved ? Green : Grey));
            const char *why = g_import_state == WGNX_CTL_IMPORT_FAILED && !g_import_text[0] ? g_import_url : g_import_text;
            if (why[0]) DrawTwoLines(r, why, x + 20, y + 80, 17, White, 40);
            if (saved) r->drawString("Press B to see it connect.", false, x + 20, y + 140, 15, r->a(Grey));
            else r->drawString("Press B, then A on Add config to open it again.", false, x + 20, y + 140, 15, r->a(Grey));
            return;
        }
        r->drawString("Scan this with your phone, or open the", false, x + 20, y + 25, 15, r->a(White));
        r->drawString("address in a browser on the same Wi-Fi:", false, x + 20, y + 45, 15, r->a(White));
        // The same gap above and below the code: from the text's baseline
        // above, and to the address's cap height (about 13 px at 17) below.
        constexpr s32 Gap = 24;
        s32 ty = y + 45 + Gap;
        if (g_qr_ok) {
            const int n = qrcodegen_getSize(g_qr);
            const int quiet = 3, scale = std::max(1, std::min((w - 40) / (n + 2 * quiet), 200 / (n + 2 * quiet)));
            const int side = (n + 2 * quiet) * scale;
            const s32 qx = x + (w - side) / 2;
            r->drawRect(qx, ty, side, side, r->a(White));
            for (int my = 0; my < n; my++)
                for (int mx = 0; mx < n; mx++)
                    if (qrcodegen_getModule(g_qr, mx, my)) r->drawRect(qx + (quiet + mx) * scale, ty + (quiet + my) * scale, scale, scale, r->a(Black));
            ty += side + Gap + 13;
        } else {
            ty += 30;
        }
        r->drawString(g_import_url, false, x + 20, ty, 17, r->a(White));
        ty += 32;
        // The last upload that didn't load, if any.
        if (g_import_text[0]) {
            ty += DrawLines(r, g_import_text, x + 20, ty, 15, Yellow, 46, 3) * 18 + 4;
        }
        r->drawString("Paste or upload your server's config there.", false, x + 20, ty, 15, r->a(Grey));
        r->drawString("This closes once one is saved, or after", false, x + 20, ty + 20, 15, r->a(Grey));
        r->drawString("10 minutes. Keep it open meanwhile.", false, x + 20, ty + 40, 15, r->a(Grey));
        // Once a config has arrived the page clearly opens.
        if (!g_import_text[0]) DrawLines(r, "Page won't open? Guest and public Wi-Fi often block it: connect the Switch to your phone's hotspot instead.", x + 20, ty + 70, 15, Grey, 46, 3);
    }

    class ImportGui : public tsl::Gui {
        public:
            ImportGui() {
                g_import_phase = ImportPhase::Opening;
                g_import_text[0] = 0;
                g_qr_ok = false;
                ctl::g_import_watch = true;
                ctl::g_import_start = true;
                ctl::Wake();
            }

            ~ImportGui() override {
                ctl::g_import_watch = false;
                // Closes it if it's still open (and frees it either way).
                ctl::g_import_stop = true;
                ctl::Wake();
                g_import_phase = ImportPhase::Off;
            }

            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("WireGuard", "Add config");
                auto *list = new tsl::elm::List();
                list->addItem(new Drawer(DrawImport), 480);
                frame->setContent(list);
                return frame;
            }

            void update() override {
                if (++m_frames % 30 != 0) return;
                Poll();
                Refresh();
            }

        private:
            u32 m_frames = 0;
    };

    // This Switch's public key, big enough to compare with the server's
    // peer list a character at a time.
    void DrawKey(tsl::gfx::Renderer *r, s32 x, s32 y, s32 w, s32 h) {
        if (!g_public_key[0]) {
            r->drawString("No .conf is loaded, so there's no key yet.", false, x + 20, y + 30, 17, r->a(Grey));
            return;
        }
        char half[24];
        std::snprintf(half, sizeof half, "%.22s", g_public_key);
        r->drawString(half, false, x + 20, y + 35, 20, r->a(White));
        std::snprintf(half, sizeof half, "%s", g_public_key + std::min<size_t>(22, std::strlen(g_public_key)));
        r->drawString(half, false, x + 20, y + 62, 20, r->a(White));
        r->drawString("Your server needs this key for the Switch.", false, x + 20, y + 105, 15, r->a(Grey));
        r->drawString("If your server made the config, it has it.", false, x + 20, y + 127, 15, r->a(Grey));
        r->drawString("If you made the config, add this key on the", false, x + 20, y + 149, 15, r->a(Grey));
        r->drawString("server as the Switch's PublicKey.", false, x + 20, y + 171, 15, r->a(Grey));
    }

    class KeyGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("WireGuard", "This Switch's public key");
                auto *list = new tsl::elm::List();
                list->addItem(new Drawer(DrawKey), 200);
                frame->setContent(list);
                return frame;
            }

            void update() override {
                if (++m_frames % 30 != 0) return;
                Poll();
                Refresh();
            }

        private:
            u32 m_frames = 0;
    };

    class MainGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                Refresh();
                auto *frame = new tsl::elm::OverlayFrame("WireGuard", "wireguard-nx " APP_VERSION);
                auto *list = new tsl::elm::List();
                list->addItem(new Drawer(DrawStatus), 155);
                if (!g_status_ok) ReadWhyNotRunning();

                m_toggle = new tsl::elm::ToggleListItem("WireGuard", !(g_status_ok && g_status.state == WGNX_CTL_PAUSED));
                m_toggle->setStateChangedListener([](bool on) {
                    CtlSetPaused(!on);
                    Refresh();
                });
                list->addItem(m_toggle);

                // Every peer, and when it last handshook.
                m_peers = new tsl::elm::ListItem("Connections", PeersValue());
                m_peers->setClickListener([](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    tsl::changeTo<PeersGui>();
                    return true;
                });
                list->addItem(m_peers);

                // Which .conf is in use; A picks another.
                m_conf = new tsl::elm::ListItem("Config", g_conf_name[0] ? g_conf_name : "");
                m_conf->setClickListener([](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    tsl::changeTo<ConfGui>();
                    return true;
                });
                list->addItem(m_conf);

                // A .conf from a phone or computer, over Wi-Fi.
                auto *add = new tsl::elm::ListItem("Add config");
                add->setClickListener([](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    if (!g_status_ok) return true;
                    tsl::changeTo<ImportGui>();
                    return true;
                });
                list->addItem(add);

                // What the server must list for the Switch.
                auto *key = new tsl::elm::ListItem("Public key");
                key->setClickListener([](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    tsl::changeTo<KeyGui>();
                    return true;
                });
                list->addItem(key);

                // Stop or start the sysmodule itself (not its boot setting).
                m_power = new tsl::elm::ListItem(PowerLabel());
                m_power->setClickListener([](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    switch (PowerAction()) {
                        case Action::Stop:       BeginStop(); break;
                        case Action::Start:      StartSysmodule(); break;
                        case Action::TurnBackOn: TurnBackOn(); break;
                        case Action::None:       break;
                    }
                    return true;
                });
                list->addItem(m_power);
                list->addItem(new Drawer(DrawMessage), 50);

                // The sysmodule's "Connected. IP: ..." toast at boot; off is
                // a marker file it checks when it connects.
                auto *notice = new tsl::elm::ToggleListItem("Connection notice", !MarkerExists(NoNoticePath));
                notice->setStateChangedListener([](bool on) { SetMarker(NoNoticePath, !on); });
                list->addItem(notice);

                // The sysmodule's check for a newer release on GitHub, once
                // per boot soon after connecting (a toast if there is one).
                auto *updates = new tsl::elm::ToggleListItem("Check for updates", !MarkerExists(NoUpdateCheckPath));
                updates->setStateChangedListener([](bool on) { SetMarker(NoUpdateCheckPath, !on); });
                list->addItem(updates);

                list->addItem(new Drawer(DrawInfo), 140);
                list->addItem(new Drawer(DrawTip), 85);
                frame->setContent(list);
                return frame;
            }

            void update() override {
                // Poll about twice a second.
                if (++m_frames % 30 != 0) return;
                Poll();
                Refresh();
                const bool on = !(g_status_ok && g_status.state == WGNX_CTL_PAUSED);
                if (m_toggle && !ctl::g_pause_pending && m_toggle->getState() != on) m_toggle->setState(on);
                if (m_peers) {
                    const std::string value = PeersValue();
                    if (value != m_peers_value) {
                        m_peers->setValue(value);
                        m_peers_value = value;
                    }
                }
                if (m_conf) {
                    const std::string value = g_status_ok && g_conf_name[0] ? g_conf_name : "";
                    if (value != m_conf_value) {
                        m_conf->setValue(value);
                        m_conf_value = value;
                    }
                }
                if (m_power) {
                    const char *label = PowerLabel();
                    if (label != m_power_label) {
                        m_power->setText(label);
                        m_power_label = label;
                    }
                }
            }

        private:
            enum class Action { None, Stop, Start, TurnBackOn };

            static std::string PeersValue() {
                if (!g_status_ok || g_status.state == WGNX_CTL_STARTING) return "";
                if (g_peer_count == 0) return "None";
                return std::to_string(g_status.peers_up) + " of " + std::to_string(g_peer_count) + " up";
            }

            static Action PowerAction() {
                if (g_phase != Phase::Idle) return Action::None;
                if (g_have_ctl && g_status_ok) return g_status.state == WGNX_CTL_STOPPING ? Action::None : Action::Stop;
                if (SysmoduleRunning()) return Action::None;
                return g_crashed[0] ? Action::TurnBackOn : Action::Start;
            }

            static const char *PowerLabel() {
                switch (g_phase) {
                    case Phase::Stopping:
                    case Phase::Exiting:  return "Stopping...";
                    case Phase::Starting: return "Starting...";
                    case Phase::Idle:     break;
                }
                if (g_have_ctl && g_status_ok) return g_status.state == WGNX_CTL_STOPPING ? "Restart the console to finish" : "Stop wireguard-nx";
                return g_crashed[0] ? "Turn back on" : "Start wireguard-nx";
            }

            tsl::elm::ToggleListItem *m_toggle = nullptr;
            tsl::elm::ListItem *m_peers = nullptr;
            std::string m_peers_value;
            tsl::elm::ListItem *m_conf = nullptr;
            std::string m_conf_value;
            tsl::elm::ListItem *m_power = nullptr;
            const char *m_power_label = nullptr;
            u32 m_frames = 0;
    };

    // Ultrahand shows notifications ("Connected", updates) only while its
    // own menu is the loaded overlay, and a hidden Tesla overlay stays loaded.
    // With Ultrahand installed, hiding exits instead, back to a hidden menu.
    bool g_exit_on_hide = false;

    class WireGuardOverlay : public tsl::Overlay {
        public:
            void initServices() override {
                ctl::Start();
                tsl::hlp::doWithSDCardHandle([] {
                    if (DIR *d = opendir("sdmc:/config/ultrahand/notifications")) {
                        g_exit_on_hide = true;
                        closedir(d);
                    }
                });
            }

            // From the combo, HOME or a touch outside us (Tesla's input thread).
            void onHide() override {
                if (!g_exit_on_hide) return;
                // Without --skipCombo the menu starts hidden, as at boot.
                envSetNextLoad("sdmc:/switch/.overlays/ovlmenu.ovl", "ovlmenu.ovl");
                close();
            }

            void exitServices() override {
                ctl::Finish();
            }

            std::unique_ptr<tsl::Gui> loadInitialGui() override {
                return initially<MainGui>();
            }
    };

}

int main(int argc, char **argv) {
    return tsl::loop<WireGuardOverlay>(argc, argv);
}
