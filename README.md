# wireguard-nx

[![Release](https://img.shields.io/github/v/release/UnderwaterOverground/wireguard-nx)](https://github.com/UnderwaterOverground/wireguard-nx/releases/latest)
[![License](https://img.shields.io/badge/license-GPL--2.0%20%2F%20BSD--3-blue)](#license)
[![Discord](https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white)](https://discord.gg/GjUuBEqRYb)

WireGuard for the Nintendo Switch. Runs in the background on Atmosphère and connects homebrew to your own WireGuard server, so you can use Moonlight, reach your NAS, or access your home network away from home.

No account, relay, or per-app setup. Just a standard WireGuard config.

> Unofficial project. Not affiliated with Nintendo or the WireGuard project. WireGuard and its logo are trademarks of Jason A. Donenfeld.

## Features

<img src="docs/images/connections.png" align="right" width="280" alt="WireGuard connections in Ultrahand">

- Runs at boot and reconnects after sleep.
- Works with homebrew launched through hbmenu, including supported home-screen forwarders.
- Add your config from your phone: scan a QR code on the Switch, then paste the config or choose the file. No need to take out the SD card.
- Uses regular WireGuard `.conf` files: multiple peers, pre-shared keys, hostnames and keepalives are supported.
- [AmneziaWG](#amneziawg) configs work as they are.
- Ultrahand overlay for connection status, peer handshakes, traffic, pause/start/stop and switching configs.
- Optional update notifications and [sys-ftpd](https://github.com/cathery/sys-ftpd) access over the tunnel.
- Fixed 2.5 MB memory usage.

## Requirements

- A Switch running [Atmosphère](https://github.com/Atmosphere-NX/Atmosphere). Tested on a Mariko with Atmosphère 1.12.0 / firmware 22.5.0.
- [Ultrahand](https://github.com/ppkantorski/Ultrahand-Overlay) for the overlay and notifications (optional, but recommended).
- A WireGuard server you can add the Switch to. Unraid, UniFi, OPNsense, pfSense, Fritz!Box, wg-easy and `wg-quick` are all fine. For access away from home, the server needs to be reachable over UDP.

## Installation

### 1. Download and extract the ZIP

Download the ZIP from **Assets** on the [latest release](https://github.com/UnderwaterOverground/wireguard-nx/releases/latest) page (not either of the “Source code” downloads), then extract it on your computer.

### 2. Copy the files to your SD card

Turn the Switch off before removing its SD card, then open the card on your computer.

The **SD card root** is the first folder you see when you open the card. Your existing `atmosphere` and `switch` folders are there. All the destinations below start from it.

Copy these three items from the extracted ZIP:

| In the extracted ZIP | Where to put it on the SD card |
|---|---|
| The `4200000000005747` folder inside `atmosphere/contents` | Inside `atmosphere/contents` |
| The `wireguard-nx.ovl` file inside `switch/.overlays` | Inside `switch/.overlays` |
| The `wireguard-nx` folder inside `config` | Inside `config` |

Create any missing destination folders first.

**On macOS:** press **Cmd + Shift + .** in Finder to show the hidden `.overlays` folder. Follow the table rather than dragging the ZIP's whole `atmosphere`, `config` or `switch` folders onto the card: Finder may replace the existing folder, which would remove the rest of your setup.

To check, look for these files on the card:

```text
SD card
├── atmosphere
│   └── contents
│       └── 4200000000005747
│           └── exefs.nsp
├── switch
│   └── .overlays
│       └── wireguard-nx.ovl
└── config
    └── wireguard-nx
        └── config.ini.example
```

Put the card back in the Switch and turn it on.

### 3. Add the Switch on your WireGuard server

On your server, add a peer (some servers call it a client) for the Switch. The server then gives you a config file for it, with the Switch's keys already in it. That file is all the Switch needs: don't change it. There are [steps for common servers](docs/SETUP.md#on-common-servers) in the setup guide.

While you're there, check two things:

- **Endpoint** is your home's public address or a DDNS name, not an address starting `192.168.` or `10.`, so it works away from home. The server's UDP port (often 51820) must be forwarded to it.
- **AllowedIPs** covers what the Switch should reach: the server's tunnel address, plus your home network (`192.168.1.0/24`, say) for your PC or NAS. `0.0.0.0/0` sends all homebrew internet traffic through your server too.

If your server asks for the Switch's *public key* instead of giving you a file (pfSense, plain `wg`), go on to step 4: the Switch makes its keys there.

### 4. Send the config to the Switch

With the Switch on your home Wi-Fi, open Ultrahand with **L + D-pad Down + R3**, select **WireGuard**, then select **Add config**.

Scan the QR code with your phone, or type the address it shows into a browser on a computer on the same Wi-Fi. On that page, paste the config or choose the file, then select **Send to Switch**. A `.zip` from your server works as it is, and so does an Amnezia `vpn://` key.

**Page won't open?** Hotel, café, school and guest Wi-Fi often stop devices on it from reaching each other. Turn on your phone's hotspot, connect the Switch to it, and select **Add config** again. Or copy the file to the SD card (below).

The Switch checks the config, saves it in `config/wireguard-nx` on the SD card, and starts using it straight away.

**Server wants the Switch's public key?** On the same page, open **Does your server ask for the Switch's public key instead?** and give your server the key shown there. Then write the rest of the config (the page has a template), leave out the `PrivateKey` line, and send it. The Switch adds its own private key, which never leaves the console.

**Without Ultrahand:** save the config file in `config/wireguard-nx` on the SD card instead (any name ending `.conf`), then restart the Switch.

### 5. Check it connected

The overlay should show **Connected** and the Switch's tunnel address within a few seconds. From then on, you get a connection notification after each boot if you're using Ultrahand.

### If it doesn't connect

The overlay says what's wrong:

| Message | What to check |
|---|---|
| **No config** | There's no config yet. Select **Add config** and send one, or copy a `.conf` file to `config/wireguard-nx`. |
| **Config error** | The overlay names the file and the line it couldn't read. Get a fresh config from your server and send it with **Add config**. |
| **Couldn't find the server** … | The name in your config's Endpoint doesn't exist. Check its spelling, and that your DDNS name is up to date. |
| **The Endpoint** … **is a home-network address** | The Endpoint only works at home. Change it to your home's public IP or a DDNS name. |
| **Your server** … **isn't answering** | Check that its UDP port is forwarded to it, and that it lists the Switch's public key (shown under **Public key** in the overlay). With AmneziaWG, also check that the `Jc`, `S1`, `H1`… settings match the server's: get a fresh config rather than typing them. |
| **No WireGuard menu in Ultrahand** | Check that `wireguard-nx.ovl` is inside `switch/.overlays` on the SD card. |

To rule the Switch out, import the same config into the WireGuard app on your phone, turn off Wi-Fi, and see whether it connects over mobile data. Turn the phone's tunnel off again afterwards: two devices using the same config knock each other off.

There's more in the [setup and troubleshooting guide](docs/SETUP.md).

### Updating

Download and extract the newer ZIP, copy its files to the same places on your SD card, replacing the older ones, and restart the Switch. Your configs and settings are kept.

## Moonlight

Add your PC by its WireGuard peer name or an IP reachable through the tunnel. **Using a name works better**, because Moonlight otherwise treats private IPs as local and sends packets large enough to require fragmentation.

Type it in rather than picking your PC from the ones Moonlight finds on your network. A PC picked there is saved with its home network address, which only works away from home if your `AllowedIPs` include your home network, and never gets the smaller packets a name gives. If that's how you added it, remove the PC in Moonlight and add it again by typing its name.

These are the bitrates I found reliable at 60 FPS, tested against full-screen moving noise:

| Resolution | Added by name | Added by private IP |
|---|---|---|
| 720p | 25 Mbit/s | 20 Mbit/s |
| 1080p | 20 Mbit/s | Use 720p instead |

To name a peer, put `# Name = gaming-pc` under its `[Peer]` entry. If the PC is elsewhere on your server's LAN, add this anywhere in the config (the IP must be covered by `AllowedIPs`):

```ini
# Host = gaming-pc 192.168.1.50
```

If your server's DNS knows the PC's name, list the name alone instead, and wireguard-nx looks it up through the config's `DNS =` server:

```ini
# Host = gaming-pc.home.lan
```

Then add `gaming-pc` in Moonlight. wireguard-nx maps it to a stand-in address so Moonlight uses smaller packets. Names are written to Atmosphère's hosts file, so there needs to be one in `atmosphere/hosts` (most setups have one already). Artemis defaults to 35 Mbit/s at 1080p; lower that to 20.

## Multiple configs

Send more configs with **Add config**, or put more `.conf` files in `config/wireguard-nx`, and switch between them on the overlay's **Config** page. The choice is remembered after a restart.

## AmneziaWG

A config from the Amnezia app or `amneziawg-tools` works unchanged: the `Jc`/`Jmin`/`Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5` and `HeaderProtectionKey` settings are read from `[Interface]` and the Switch sends junk, padded handshakes, disguised headers and, with a key, encrypted headers exactly as the server expects. Nothing else changes. A config without those keys is plain WireGuard.

AmneziaWG 3's other settings (`ContentPaddingAddition`, `RandomTrailers`, the timing keys) only change what a sender does; the Switch accepts them, accepts a server's random trailers, and sends plain-sized packets itself, which every AmneziaWG server takes. `S4` bytes ride on every packet, so the default MTU drops by `S4` unless `MTU` is set.

## Limitations

- **Homebrew only.** Games and Nintendo services don't use the tunnel. Home-screen forwarders with title IDs starting `01` need an entry in `mitm_titles` ([instructions](docs/SETUP.md#home-screen-forwarders)).
- One tunnel at a time. Server connections use IPv4; IPv6 *inside* the tunnel works.
- Tunnel DNS covers only the names you list. A `# Host = nas.home.lan` line is looked up through your config's `DNS =` server ([details](docs/SETUP.md#using-it)); other names are looked up on the Switch's current network as usual.
- Devices on the Switch's current Wi-Fi network are reached directly, not through the tunnel.
- Use **Stop** in the WireGuard overlay to stop it without rebooting (close homebrew first). Disabling it in Sysmodules requires a restart.
- Tested on one Mariko Switch so far. Reports from other models are welcome.

## FAQ

**Will this affect online games or Nintendo services?** No. It only handles homebrew traffic to configured addresses, and leaves Atmosphère's Nintendo-server blocking alone.

**Will it keep working after a system update?** Minor updates (say 23.5 to 23.6) are fine. A new major version (24.0) needs a new wireguard-nx: until then it won't start, and the overlay tells you which firmware it runs on. Update Atmosphère first, as you would anyway. A new release normally follows soon after Atmosphère's, and the update notification lets you know when it's out.

**Can I run it alongside tailscale-nx?** Both can be installed, but only one can handle homebrew at a time. Disable the other in Sysmodules.

**Orange screen when waking during a Moonlight stream?** That's a [Moonlight-Switch issue](https://github.com/XITRIX/Moonlight-Switch/issues/306), also reproducible without wireguard-nx. End the stream before putting the Switch to sleep.

**Artemis won't launch twice?** Close hbmenu from HOME and reopen it. This happens without wireguard-nx too.

**Is the connection private?** WireGuard encrypts traffic between the Switch and your server. There's no account or relay. The optional update check contacts GitHub.

**Need help?** Check the [troubleshooting guide](docs/SETUP.md#troubleshooting), join [Discord](https://discord.gg/GjUuBEqRYb), or [open an issue](https://github.com/UnderwaterOverground/wireguard-nx/issues). Include `config/wireguard-nx/sysmodule.log` if reporting a bug.

## Building and credits

Build instructions are in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). The build runs in Docker, and most tests don't need a Switch.

Forked from [tailscale-nx](https://github.com/UnderwaterOverground/tailscale-nx), replacing the Tailscale integration with plain WireGuard. Uses [tailscale-rs](https://github.com/tailscale/tailscale-rs), [libstratosphere](https://github.com/Atmosphere-NX/Atmosphere), [libnx](https://github.com/switchbrew/libnx), [libtesla](https://github.com/WerWolv/libtesla), [smoltcp](https://github.com/smoltcp-rs/smoltcp), [rustls](https://github.com/rustls/rustls) and [RustCrypto](https://github.com/RustCrypto). Also drew on [sys-GRID0](https://github.com/redluigi323/sys-GRID0), [ryu_ldn_nx](https://github.com/Ethiquema/ryu_ldn_nx) and [chrisbraucker's earlier wireguard-nx](https://github.com/chrisbraucker/wireguard-nx).

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party licences.

## License

The sysmodule, overlay and socket layer are GPL-2.0-or-later ([LICENSE](LICENSE)). The Rust engine under `crates/` is BSD-3-Clause ([crates/LICENSE](crates/LICENSE)).

## Found it useful?

If wireguard-nx helped you, a ⭐ on the repo is always appreciated. It's how
we know it's helping someone.
