# Setting up wireguard-nx

wireguard-nx connects a modded Switch to your own
[WireGuard](https://www.wireguard.com) server. It runs in the background
from boot. Homebrew such as Moonlight can then reach your PC and home network
through the tunnel, from anywhere.

It affects **homebrew only** (apps launched from hbmenu or another homebrew
launcher, and home-screen forwarders). Games and Nintendo's own apps never
see the tunnel.

## What you need

- **Atmosphère**: tested with 1.12.0 on firmware 22.5.0. To set it up, follow
  the [NH Switch Guide](https://switch.hacks.guide/).
- **[Ultrahand Overlay](https://github.com/ppkantorski/Ultrahand-Overlay)**
  with nx-ovlloader. It is optional, but you need it for the status screen,
  the peer list, the config picker and the notifications.
- A **WireGuard server** you can add a peer to (see below).

## Install

The [README](../README.md#installation) walks through it step by step, including
how to copy the files on Windows and on a Mac. In short, copy these to the SD
card, adding them to the folders already there:

| Path | What |
|---|---|
| `atmosphere/contents/4200000000005747/` | The sysmodule. `flags/boot2.flag` makes it start at boot. |
| `switch/.overlays/wireguard-nx.ovl` | The overlay: status, peers, a pause switch, config picker, stop and start |
| `config/wireguard-nx/config.ini.example` | Settings template (optional; see below) |

Then restart the console, and add your configuration (below).

## Adding your configuration

The Switch needs the config file your WireGuard server makes for it (see
[the configuration file](#the-configuration-file)). There are two ways to
get it there.

### Over Wi-Fi (Add config)

1. With the Switch on your home Wi-Fi, open the overlay and select
   **Add config**. It shows a QR code and an address such as
   `http://192.168.1.20/k7f3q2ab`.
2. Scan the code with your phone, or open the address in a browser on a
   computer on the same network.
3. Paste the config, or choose the file, and select **Send to Switch**.
   Any of these work:
   - a `.conf` file, or its text;
   - the `.zip` some servers give you (Unraid's download, say): the page
     takes the `.conf` out of it;
   - an Amnezia `vpn://` key: the page unpacks it.
4. The Switch checks it with the same rules as at boot. If it doesn't load,
   the page says which line is wrong. If it does, it's saved in
   `config/wireguard-nx` (under the name you give, or `wg0.conf`; an
   existing file is never replaced) and used straight away.

If the page won't open on your phone: hotel, café, school and guest Wi-Fi
often stop devices on it from reaching each other. Turn on your phone's
hotspot, connect the Switch to it, and select **Add config** again. Or
[copy the file to the SD card](#on-the-sd-card).

The page closes once a config is saved, after 10 minutes, when you leave
**Add config** in the overlay, or when the Switch sleeps. Its address
has a random code that changes each time, and only devices on the Switch's
own network can open it. The config travels over your home network
unencrypted, as it would with FTP; the Switch-made key below avoids even
that.

**Keys made on the Switch.** For a server that wants the Switch's public
key rather than giving you a file (pfSense, plain `wg`), open **Does your
server ask for the Switch's public key instead?** on the page. It shows a
public key from a key pair the Switch made; give that to your server. Then
write the rest of the config (**Fill in a template** starts one), with no
`PrivateKey` line, and send it: the Switch puts in its own private key.
The pair is kept in `config/wireguard-nx/new-key` until a config uses it,
so you can close the page and come back.

### On the SD card

Save the file in `config/wireguard-nx` on the SD card. Any name ending
`.conf` works. Then restart the console.

## The configuration file

wireguard-nx reads the same `[Interface]` / `[Peer]` file as `wg-quick` and
every WireGuard app. Your server makes one when you add a peer for the
Switch; [add it](#adding-your-configuration) with **Add config** or on the
SD card. With several, pick one under **Config** in the overlay.

The `PrivateKey` line is the Switch's private key. Your server makes it
along with the matching public key when you add the peer, keeps the public
one, and puts the private one in the file it gives you. Use the file as it
is. (A server that wants the Switch's public key instead gets one the
Switch makes: see [keys made on the Switch](#over-wi-fi-add-config).)

```ini
[Interface]
PrivateKey = <the Switch's private key>
Address = 10.253.0.2/32

[Peer]
# Name = gaming-pc
PublicKey = <the server's public key>
PresharedKey = <optional>
AllowedIPs = 10.253.0.1/32, 192.168.1.0/24
Endpoint = home.example.com:51820
PersistentKeepalive = 25
```

- **`AllowedIPs`** is what the Switch reaches through the tunnel: the
  server's tunnel address, plus your home network if the server routes it.
  `0.0.0.0/0` sends all of homebrew's internet traffic through the server
  (fine, but slower, and your server sees it all).
- **`Endpoint`** is the server as seen from the internet: a host name
  (dynamic DNS is fine; it's looked up again when the tunnel goes quiet)
  or an address, and the UDP port forwarded to it.
- **`PersistentKeepalive = 25`** keeps NAT mappings alive. Add it if your
  server's file doesn't have it.
- **`# Name = gaming-pc`** under a `[Peer]` names it (the overlay, and the
  hosts file, so Moonlight can use the name). Unraid's `#Tower` style and
  wg-easy's `### Client: name` are understood too. Names are lowercased and
  spaces become `-`.
- `DNS`, `MTU`, `ListenPort` and the `PostUp`-style lines of wg-quick are
  accepted; the scripts are ignored. `DNS` servers are only asked about
  the names you list with `# Host` (see [Using it](#using-it)). Several
  `[Peer]` sections work, as do IPv6 addresses inside the tunnel.

### On common servers

In every case: the Endpoint must be your home's public address or a DDNS
name, with the server's UDP port forwarded to it, for the Switch to connect
away from home. Most servers' configs leave out `PersistentKeepalive`; add
`PersistentKeepalive = 25` under `[Peer]` (the overlay's **Add config**
page takes the edited text).

<details>
<summary><b>Unraid (VPN Manager)</b></summary>

1. **Settings → VPN Manager**. Set **Local endpoint** on the tunnel to your
   DDNS name (it defaults to your current public address, which changes
   on most home connections).
2. **Add Peer**, give it a name, **Generate Keypair**, and set **Peer type
   of access** to **Remote access to LAN**, so the Switch reaches your home
   network. **Apply**.
3. Click the eye icon (**View Peer Config**) next to the peer. Copy the text,
   or use **Download**: that gives a `.zip`, which **Add config** takes as
   it is.
4. Forward UDP 51820 (or your tunnel's port) on your router to the Unraid
   server.
</details>

<details>
<summary><b>wg-easy</b></summary>

1. The **Host** you set up (v15: the first-run setup, or **Admin Panel →
   Config → Host**; v14: `WG_HOST`) must be your public address or DDNS
   name.
2. **New Client**, give it a name, **Create Client**.
3. **Download Configuration** on the client gives the `.conf`.
   Newer versions also have **View Configuration**, with a **Copy** button.
4. Its configs send everything through the server (`AllowedIPs =
   0.0.0.0/0, ::/0`) and have no keepalive: add `PersistentKeepalive = 25`.
</details>

<details>
<summary><b>UniFi gateways</b></summary>

1. **Settings → VPN → VPN Server → Create VPN Server**, type
   **WireGuard**.
2. **Add Client**, name it, and download its configuration file. Then add
   the client and select **Apply Changes**: until you do, the server
   doesn't know the Switch and turns it away.
3. If your gateway's WAN address isn't your public one, or you use DDNS,
   turn on **Use Alternate Address for Clients** and enter your public
   address or DDNS name, so the config's Endpoint is right.
</details>

<details>
<summary><b>OPNsense</b></summary>

1. On your WireGuard instance, set **Endpoint** (in its Peer generator
   section) to your public address or DDNS name and port.
2. **VPN → WireGuard → Peer generator**: pick the instance, name the
   peer, and copy the text from the **Config** box *before* saving: in
   older versions it can't be shown again.
3. Allow the Switch's traffic with a firewall rule on the WireGuard
   interface, and UDP to the WireGuard port on WAN.
</details>

<details>
<summary><b>Fritz!Box</b></summary>

1. The Fritz!Box needs a MyFRITZ! account (**Internet → MyFRITZ!
   Account**) or a DynDNS name (**Internet → Permit Access → DynDNS**),
   and a public IPv4 address or IPv6 from your provider.
2. **Internet → Permit Access → VPN (WireGuard)** → **Add WireGuard
   Connection** → **Connect a single device**, then follow the steps:
   name it, and confirm on the box if asked.
3. **Download Settings** gives the `.conf`. Its Endpoint is your MyFRITZ!
   (or DynDNS) name. Its `AllowedIPs` usually sends everything through
   the Fritz!Box; that works, or narrow it to your home network.
</details>

<details>
<summary><b>MikroTik (RouterOS 7.12 or later)</b></summary>

1. Add the peer with `private-key=auto` and set its `client-address` and
   `client-endpoint` (your public address or DDNS name: without it, the
   config has no Endpoint).
2. `/interface/wireguard/peers/show-client-config` prints the config
   (and a QR code: from RouterOS 7.21, add `show-sensitive` for that);
   copy the text.
</details>

<details>
<summary><b>pfSense</b></summary>

pfSense doesn't make configs for its peers: use the Switch's own key.

1. Open **Add config** in the overlay and the page on your phone, then
   **Does your server ask for the Switch's public key instead?**, and copy
   the key.
2. **VPN → WireGuard → Peers → Add Peer**: your tunnel, **Dynamic
   Endpoint**, **Public Key** = the Switch's key, **Allowed IPs** = the
   Switch's tunnel address (e.g. `10.6.210.2/32`). Save and apply.
3. Back on the page, **Fill in a template** and complete it: the Switch's
   `Address`, the tunnel's **public** key as `PublicKey`, your public
   address and port as `Endpoint`, and in `AllowedIPs` what the Switch
   should reach. Send it.
4. pfSense needs firewall rules too: UDP to the WireGuard port on WAN, and
   a rule on the WireGuard interface.
</details>

<details>
<summary><b>Amnezia app (AmneziaWG)</b></summary>

1. **Share → Share VPN Access**, the **Connection** tab, protocol
   **AmneziaWG**.
2. Either share it as a `vpn://` key and paste that into **Add config**,
   or pick **AmneziaWG native format** and use the file or its text.
</details>

<details>
<summary><b>Linux with <code>wg</code> or <code>awg</code></b></summary>

Use the Switch's own key, as for pfSense: copy its public key from the
**Add config** page, then on the server:

```sh
wg set wg0 peer <the Switch's public key> allowed-ips 10.0.0.2/32
wg-quick save wg0   # keep it after a restart
```

(`awg` and `awg-quick` for AmneziaWG.) Then fill in the template on the
page and send it.
</details>

### Making the keys yourself

The simplest way is to let the Switch make them: see
[keys made on the Switch](#over-wi-fi-add-config). To make a pair on a
computer instead, then write the Switch's file from the example above:

- **With `wg`** (Linux, or macOS with `brew install wireguard-tools`):
  `wg genkey | tee switch.key | wg pubkey > switch.pub`. `switch.key` is
  the private key for the Switch's file; `switch.pub` goes to the server.
- **With the WireGuard app** (Windows, macOS): **Add empty tunnel**. It
  shows a new private key in the text and the public key above it. Copy
  both, then delete the tunnel.

Give the server the public key, with `AllowedIPs` set to the Switch's
tunnel address (e.g. `10.253.0.2/32`).

Treat the `.conf` like a password: it contains the Switch's private key,
and anyone with it can join your network as the Switch.

## Using it

- **Moonlight:** add your PC by its peer name (e.g. `gaming-pc`) or by an
  address the tunnel reaches. At home, Moonlight may also find the PC on
  the local network and use that, which is fine. Away from home, it uses the
  tunnel.
- **Peer names:** names from the `.conf` are written into the hosts file
  Atmosphère is using (`atmosphere/hosts/emummc.txt`, `sysmmc.txt` or
  `default.txt`), pointing at each peer's first `/32` in `AllowedIPs`.
  - A private address (`10.x`, `172.16.x` to `172.31.x`, `192.168.x`) is
    written as a stand-in in `100.127.0.0/16` with the same last two
    numbers (`10.253.0.1` becomes `100.127.0.1`), so Moonlight sends video
    packets that fit the tunnel (see the
    [README](../README.md#moonlight)). Homebrew reaching the
    stand-in reaches the real address, and sees the stand-in as the other
    end. Other programs don't use the tunnel, so they're unaffected.
    `aliases=off` in `config.ini` writes the real addresses instead.
  - A stand-in always goes through the tunnel, even at home, so a stream
    by name takes the trip through the server there too.
- **Other names:** a `# Host = gaming-pc 192.168.1.50` line anywhere in the
  `.conf` names an address that isn't a peer, such as a PC on the server's
  home network, the same way. The address must be inside a peer's
  `AllowedIPs`, and the name must not be a peer's; otherwise the log says
  why it was skipped.
- **Names your server's DNS knows:** a `# Host = jellyfin.home.lan` line
  with no address is looked up through the config's `DNS =` server, over
  the tunnel, and written to the hosts file the same way. Homebrew then
  reaches `jellyfin.home.lan` (and `jellyfin`) by name, HTTPS included.
  - `DNS =` must be an IPv4 address inside a peer's `AllowedIPs` (with
    several, they're asked in order), and the address it answers must be
    too.
  - Only listed names are looked up this way; any other name is looked up
    on the Switch's current network as usual. Up to 16 names.
  - The address is asked for again before its TTL runs out (kept for at
    least a minute and at most an hour), and right away when the tunnel
    comes back. If the server stops answering, the last address stays
    until it expires; the log says when a name couldn't be looked up.
  - Atmosphère's Nintendo blocking is left alone, and names containing
    "nintendo" are never added.
  - If there's no hosts file, names stay off. wireguard-nx never creates
    one. `hosts=off` in `config.ini` turns this off.
- **Public key:** the overlay's **Public key** page shows the key your
  server must list for the Switch. The log names it too, each time a
  `.conf` loads.
- **Connected notice:** after each boot, a 5-second toast shows
  "Connected. IP: 10.x.y.z" the first time a peer handshakes. It doesn't
  appear again on wake or reconnect. Turn it off with **Connection notice**
  in the overlay.
- **Update notice:** after each boot, 10 seconds after it connects,
  wireguard-nx asks GitHub for the latest release. If it's newer than the
  installed one, a 10-second toast says so. If GitHub can't be reached,
  nothing happens (the reason is in `sysmodule.log`). This request shows
  GitHub the console's public IP address, as any web request does. Nothing
  else is sent. Turn it off with **Check for updates** in the overlay.
- **Connections:** the overlay's **Connections** page lists every peer in
  the `.conf` with the time of its last handshake: green within the last 3
  minutes (a live session), yellow if older, grey if never. Press **A** on
  a peer for its endpoint, how much was sent and received, keepalive,
  allowed IPs and whether it uses a pre-shared key.
- **Config:** with several `.conf` files in `config/wireguard-nx`, the
  overlay's **Config** page switches between them at once. The choice is
  written to `config.ini` (`conf=`), so it stays at the next boot. A
  `ListenPort` change takes effect at the next start.
- **Pause:** use the **WireGuard** switch in the overlay. While paused,
  tunnel connections fail at once and everything else works normally.
- **Stop and start:** **Stop wireguard-nx** in the overlay ends the
  sysmodule and frees its memory, until the next boot or until you press
  **Start wireguard-nx**. Its boot setting doesn't change.
  - Close homebrew apps first. Stop is refused while one has sockets through
    wireguard-nx, because closing them would break the app. It's also
    refused for a moment around sleep and wake.
  - With `mitm=homebrew,sys-ftpd`, stopping restarts sys-ftpd or ftpsrv, which drops
    any FTP connection.
  - Start works whether or not the boot setting is on, but not while
    `config/wireguard-nx/disabled` exists.
- **Turn it off completely:** in the **Sysmodules** overlay
  (ovl-sysmodules), turn off wireguard-nx's boot setting, then use **Stop**
  or restart. The Sysmodules overlay can't stop it itself: Atmosphère would
  freeze if its socket hook disappeared without being removed first.

## AllowedIPs and your own network

Addresses on the network the Switch is on are reached directly, not
through the tunnel, even when `AllowedIPs` covers them: at home,
Moonlight talks to the PC over Wi-Fi as it always did. Away from home the
same addresses go through the tunnel. The exception is a Wi-Fi network
wide enough to contain the Switch's own tunnel address (a `10.0.0.0/8`
network around `Address = 10.7.0.2/24`, say): the two overlap, and as on a
computer the narrower route wins, so the tunnel's addresses still go
through the tunnel. Loopback, link-local, multicast and broadcast
addresses never go through the tunnel.

Everything else in `AllowedIPs` goes through the tunnel, including a
`0.0.0.0/0` default route (for homebrew only; the console's own traffic is
never touched). Inbound connections work the same way: anything your peers
may send reaches homebrew listening on the Switch (an FTP server, say), as
with any WireGuard interface. There are no access rules beyond that.

## Settings (`config/wireguard-nx/config.ini`)

All settings are optional. They take effect after a restart (the overlay's
Config page switches `.conf` files at once).

| Key | Default | What |
|---|---|---|
| `conf` | the only `.conf` there is, else `wg0.conf` | Which `.conf` in `config/wireguard-nx` to use |
| `hosts` | `on` | `off` stops writing peer names to the hosts file |
| `aliases` | `on` | `off` writes peers' real private addresses to the hosts file, not stand-ins (see [Using it](#using-it)) |
| `connect_notice` | `on` | `off` turns off the "Connected" toast at boot (as does the overlay switch) |
| `update_check` | `on` | `off` stops checking GitHub for a newer release at boot (as does the overlay switch) |
| `mitm` | `homebrew` | Which programs can reach the tunnel: `homebrew`, `off`, or `homebrew,sys-ftpd` to add sys-ftpd or ftpsrv (see below) |
| `mitm_titles` | none | Title IDs of home-screen forwarders that aren't found automatically, up to 16 (see below) |
| `mitm_bsd_s` | `on` | `off` stops serving homebrew that uses the system's socket service rather than the usual one, as sphaira and SwitchWave do; those apps then can't reach the tunnel. Try it only if system features misbehave with wireguard-nx on. |
| `mitm_tls` | `on` | `off` stops passing homebrew's secure (HTTPS) connections through wireguard-nx. HTTPS to tunnel addresses then fails, but everything else keeps working. Try it if an app's HTTPS stops working with wireguard-nx on. |
| `overlay_budget_kb` | `320` | Memory for tunnel sockets, shared by all apps (128–384). Raise it only if apps report "no buffer space". |
| `log_udp` | none | Send the log to `ip:port` over UDP (a tunnel address works from anywhere) |

### Home-screen forwarders

Homebrew started from a home-screen forwarder runs as its own title, not
through hbmenu. wireguard-nx still serves it when its title ID doesn't start
with `01`, which is the case for forwarders made by the usual tools (their
IDs mostly start with `05`); Nintendo's games and apps all start with `01`.

A forwarder whose ID does start with `01` needs listing: add its title ID
(16 hex digits) to `mitm_titles`, separating several with commas or spaces:

```ini
mitm_titles=01FF000000001000, 01FF000000002000
```

The title ID is the one the forwarder was made with. The tool that made it
shows it, and title managers such as DBI or Goldleaf list installed titles
with their IDs; when a forwarder uses the tunnel, the log shows its ID
("session from program ..."). List only forwarders, and restart after
changing it. The log shows which IDs were accepted. `mitm=off` turns all of
this off.

### FTP through the tunnel (sys-ftpd, ftpsrv)

With `mitm=homebrew,sys-ftpd`, the sys-ftpd sysmodule is also reachable on
the Switch's tunnel address, e.g. `ftp://10.253.0.2:5000`. The same setting
covers ftpsrv's sysmodule (sys-ftp), on whatever port its own config sets.
This costs about 50 KB more memory, and wireguard-nx restarts the FTP
sysmodule once at boot to take it over. FTP on the local network keeps
working as before.

sys-ftpd itself has two limits, with or without wireguard-nx:
- **Speed:** about 11–14 Mbit/s on the local network and less through the
  tunnel.
- **Back-to-back transfers:** after two large transfers in a row, it refuses
  connections for about 10 seconds while its sockets close.

For big transfers, the ftpd homebrew app is much faster. It reaches the
tunnel with the default `mitm=homebrew`.

Serving an FTP sysmodule also uses extra system sessions, which every sysmodule
shares. On consoles running many sysmodules, other homebrew (such as
Moonlight) may be unable to connect while it's on. If that happens, go back
to `mitm=homebrew`.

## Memory

wireguard-nx uses exactly **2.5 MB** of the memory the system sets aside for
sysmodules, taken once when it starts. It never grows or shrinks: about
0.8 MB of code and 1.7 MB of data, including a fixed heap of about 950 KB.
Busy tunnel sockets use more of that heap, up to the `overlay_budget_kb`
limit.

- The overlay shows how much system memory is free with everything loaded.
  Keep some free: Nintendo starts some system modules only when they're
  needed, and when there's no room one of them crashes (error 2001-0132,
  often in `hid`). If you see that, turn off a sysmodule you don't need.
  - This is the room left under the system's limit for sysmodules, the
    figure those crashes depend on. Other overlays, such as Sysmodules, may
    show a higher figure: they count unused memory instead.
- At boot wireguard-nx starts before most other sysmodules, so it can't
  tell yet how much they will leave. It watches for the first two minutes:
  if less than 512 KB was ever free, it says so in a notification (with
  Ultrahand) and in the log, and the overlay's memory line turns red while
  free memory stays that low.
- Started later from the overlay, it can tell: if less than 1 MB would be
  left, it doesn't start, and the overlay and the log say why.

## Troubleshooting

- **The overlay says "No config".**
  - There's no `.conf` to use in `config/wireguard-nx`, and the message says
    what to do: send one with **Add config** or copy one there, or, if
    `config.ini`'s `conf=` names a file that isn't there, pick one of the
    others on the Config page.
  - A file saved as `wg0.conf.txt` (Windows hides the `.txt` by default) is
    renamed to `wg0.conf` at boot, so it works as it is.
- **The overlay says "Config error".**
  - It names the `.conf` and the line it couldn't read (a key that isn't
    a valid key, a missing `PrivateKey` or `Address`, an unknown setting).
    Usually part of the config is missing or was changed by hand: send a
    fresh copy from your server with **Add config**, or pick another file
    on the Config page.
- **The overlay says "Couldn't find the server ...".**
  - The name in your config's `Endpoint` doesn't exist. Check its spelling,
    and that your DDNS name is up to date. wireguard-nx tries again every
    30 s.
- **The overlay says the Endpoint "is a home-network address".**
  - The `Endpoint` is a home-network address (`192.168.x`, `10.x`,
    `172.16.x` to `172.31.x`), and the Switch is on another network. Use
    your home's public IP or a DDNS name instead; it works at home too.
- **The overlay says "Your server ... isn't answering".**
  - The Switch has sent several handshakes and the server answered none.
    WireGuard servers stay silent on purpose when something's wrong, so
    the Switch can't tell which of these it is:
    - the UDP port isn't forwarded to the server on your router, or a
      firewall drops it;
    - the server doesn't list the Switch's public key (compare the
      overlay's **Public key** page with the server's peer list), or the
      pre-shared key differs;
    - **AmneziaWG only:** the `Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`
      (and, if set, `I1`–`I5` and `HeaderProtectionKey`) settings in the
      config's `[Interface]` don't match the server's exactly. Get a fresh
      config from the Amnezia app or your server rather than typing them.
      A config with none of those settings is plain WireGuard, which an
      AmneziaWG server also ignores: if your server is AmneziaWG, the
      config must have them.
  - To rule the Switch out, import the same config into the WireGuard app
    (or the AmneziaWG app) on a phone, turn off its Wi-Fi, and see whether
    it connects over mobile data. Turn the phone's tunnel off again
    afterwards: two devices with the same key knock each other off.
- **The overlay says "Trying to reach your server..." for a while.**
  - It's still trying, or there's no reason to give yet: after two
    unanswered handshakes (about 10 seconds) it says why if it can.
    **Connections** shows per peer whether its endpoint is resolved and how
    many handshakes went unanswered.
  - A console whose clock is badly wrong can't handshake either (WireGuard
    checks timestamps). wireguard-nx corrects a wrong clock from the
    network; if the log says it couldn't, set the clock.
- **The overlay says "Idle".**
  - It was connected, but no peer has answered for 3 minutes. Without
    `PersistentKeepalive`, that's normal when nothing uses the tunnel; the
    next connection handshakes again. If it stays like this while an app is
    trying, the server has gone away.
- **The overlay says the sysmodule isn't running.**
  - If it says which firmware this version runs on, the console's firmware
    is newer than that: update wireguard-nx. A new major firmware (24.0,
    say) needs a new wireguard-nx built for it, which normally follows soon
    after Atmosphère supports it; minor updates (23.5 to 23.6) don't.
  - Check that `atmosphere/contents/4200000000005747/flags/boot2.flag`
    exists.
  - If `config/wireguard-nx/crashed` exists, wireguard-nx turned itself off.
    It does this after 3 boots in a row that ended within 3 minutes, or 2
    sleeps the console never woke from. The file says which. **Turn back on**
    in the overlay deletes it and starts wireguard-nx again.
  - If `config/wireguard-nx/disabled` exists, delete it.
  - If tailscale-nx is also installed and running, only one of the two can
    serve homebrew: turn the other off in Sysmodules.
- **The overlay says "No internet connection."**
  - The Switch lost its internet connection. wireguard-nx reconnects on its
    own once it's back. On hotel or café Wi-Fi, sign in to the network
    first.
- **The overlay says "Not responding".**
  - wireguard-nx has stopped answering. Restart the console, and send us
    `sysmodule.log.1` (the boot before the restart).
- **What happened?**
  - The log is in `config/wireguard-nx/sysmodule.log`, and the previous
    boot's log is in `sysmodule.log.1`.
  - To watch it live, set `log_udp` to a computer's address.
- **An app reports "no buffer space" (errno 105).**
  - All apps share the tunnel socket memory. Raise `overlay_budget_kb`.
- **Moonlight is slow or choppy away from home.**
  - Check Moonlight's bitrate is within the
    [limits we found safe](../README.md#moonlight), and that
    the PC is added by name (a peer name, or a `# Host =` line): a PC added
    by a local-network address (`10.x`, `172.16.x` to `172.31.x`,
    `192.168.x`) is only safe up to 20 Mbit/s at 720p.
- **Moonlight finds the PC at home but not away.**
  - Check that Moonlight's saved host includes the peer name or a tunnel
    address, that `AllowedIPs` covers the PC's address, and that the overlay
    shows **Connected**.

Still stuck? Ask on [Discord](https://discord.gg/GjUuBEqRYb) or
[open an issue](https://github.com/UnderwaterOverground/wireguard-nx/issues),
with your `sysmodule.log`.
