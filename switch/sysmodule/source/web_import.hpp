// "Add config": a small web page on the console's own network for sending
// it a .conf from a phone or computer, so nobody has to take the SD card
// out. Opened from the overlay; it closes after one config is saved, after
// WGNX_CTL_IMPORT_MINUTES, when the overlay closes it, or when the console
// sleeps. Only devices on the console's own network can reach it, and only
// with the random code in its address.
//
// The page also offers a key pair made on the console, for servers that
// want the Switch's public key: a config sent without a PrivateKey gets
// that one, so the private key never leaves the console.
#pragma once
#include <stratosphere.hpp>

namespace ams::web_import {

    // Switches to a just-saved .conf (file name in config/wireguard-nx);
    // returns WGNX_CTL_CONF_*.
    using SwitchHandler = u32 (*)(const char *name);

    void Initialize(SwitchHandler on_saved);

    // From wgnx:ctl. Start returns WGNX_CTL_IMPORT_* with the address (or
    // why not) in text.
    u32 Start(char *text, size_t cap);
    void Stop();
    u32 GetState(char *text, size_t cap);

    // Engine loop housekeeping: frees a page thread that has finished.
    void Tick();

    // From the power thread on the way to sleep: asks the page's thread to
    // close its sockets and waits for it (a bounded time). Touches no
    // socket itself.
    void StopForSleep();

}
