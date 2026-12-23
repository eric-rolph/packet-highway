# Packet Highway

[![CI](https://github.com/eric-rolph/packet-highway/actions/workflows/ci.yml/badge.svg)](https://github.com/eric-rolph/packet-highway/actions/workflows/ci.yml)
[![Live 3D Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-38bdf8?logo=github)](https://eric-rolph.github.io/packet-highway/)
[![License: MIT](https://img.shields.io/badge/license-MIT-34d399)](LICENSE)

Packet Highway turns network packets into vehicles on a 3D road. Watch your own network live, or replay a Wireshark capture and scrub straight to the trouble.

**[Open the live demo](https://eric-rolph.github.io/packet-highway/)** (nothing to install) or watch the video:

<a href="https://youtu.be/yY2ITK-Wm18" target="_blank">
  <img src="https://img.youtube.com/vi/yY2ITK-Wm18/maxresdefault.jpg" alt="Green and orange vans, purple cars and a convoy marked ×9 on a night highway that ends at a glowing LOCALHOST gate, with network statistics on the left. Opens the video on YouTube." width="600" />
</a>

| What you want | What to use |
|---|---|
| See it move | The [live demo](https://eric-rolph.github.io/packet-highway/), which starts with synthetic traffic |
| Look at a `.pcap` or `.pcapng` file | The **PCAP** tab in the demo, or the same tab in your own copy |
| Watch real traffic live | [Your own copy](#quick-start), with [capture rights](#live-capture-of-real-traffic) |

## Before you capture

Capture only on networks that you own or have permission to monitor. Captures can show who talked to whom, and which sites they looked up.

**The local server has no sign-in.** It listens on `127.0.0.1`, so only your own computer can reach it. If you change that with `--host`, anyone who can reach the server can list your network interfaces and watch your live traffic.

### What leaves your machine

| When you | Where the data goes |
|---|---|
| Open a capture on the demo page | Once the page has finished loading, it is read in your browser and not uploaded. |
| Open a capture in your own copy | It goes to the server you started, which writes a temporary file and deletes it after parsing. |
| Capture live traffic | Your server sends the page a summary of each packet: addresses, ports, sizes, DNS names and TLS server names. It also keeps the latest 5,000 full packets in memory until the capture ends. |
| Load either page | Your browser fetches Three.js and Tailwind from the jsDelivr CDN, and a Cloudflare Web Analytics script. The app's code passes no packet data to them. |

## Quick start

You need **Python 3.10 or later**, and an internet connection the first time the page loads. You don't need Node or npm.

Windows:

```powershell
git clone https://github.com/eric-rolph/packet-highway
cd packet-highway
python -m venv .venv
.venv\Scripts\pip install -r backend/requirements.txt
.venv\Scripts\python run.py
```

macOS or Linux:

```bash
git clone https://github.com/eric-rolph/packet-highway
cd packet-highway
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/python run.py
```

Open **http://127.0.0.1:8000** and choose a tab:

- **LIVE**: pick *Demo traffic*, which works everywhere, or a real network interface.
- **PCAP**: press *Load sample*, or open your own `.pcap` or `.pcapng` file.

### Live capture of real traffic

Demo traffic and capture files never need special rights. A real interface does:

| System | What to do |
|---|---|
| **Windows** | Install [Npcap](https://npcap.com) in WinPcap-compatible mode. If capture fails, run the server from an elevated terminal. |
| **macOS** | Run `sudo .venv/bin/python run.py`, or grant your terminal access to BPF devices. |
| **Linux** | Run `sudo .venv/bin/python run.py`, or grant the capability: `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f .venv/bin/python)` |

An optional **BPF filter**, such as `tcp port 443` or `host 192.168.1.50`, limits what is captured. If capture can't start, the page says why.

## Reading the road

The right side flows **inbound** to the glowing `LOCALHOST` gate. The left side flows **outbound** to `INTERNET`. Each lane carries one class of service: web, DNS, management, infrastructure, file transfer, other and ICMP.

| Traffic | Vehicle |
|---|---|
| DNS | Motorcycles: small, fast queries |
| HTTP, HTTPS and QUIC | Vans and trucks, longer when they carry more bytes |
| SMB, FTP, VPN and mail | Cargo vans |
| SSH, RDP and other TCP | Sedans |
| ICMP | **Police cars** with red and blue strobes, the network's patrol |
| TCP control packets | Flag-colored cars: amber opens (SYN), green accepts (SYN-ACK), purple closes (FIN), red resets (RST) |
| Other UDP, such as DHCP, NTP, SNMP and syslog | **Drones**: connectionless, so they never touch the road |
| ARP and other link-layer traffic | Maintenance carts |
| A burst of packets | A **convoy**: one long hauler for many packets. Click it for the breakdown. |

### Spacing is timing

Every vehicle in a lane moves at the same constant speed, so the gap between two vehicles shows the time between two packets. Nobody brakes and nobody overtakes.

In live mode the server sends packets every 100 ms and the page spreads each batch evenly, so gaps shorter than that aren't real.

When a packet arrives before the last one has cleared the entry, it takes the second file of its lane. When both files are full, the burst becomes a convoy. That is the same shift from packets to flows that sFlow and NetFlow make at scale. Convoys grow on a logarithmic scale. The dashboard still counts every packet the page receives, and the `MRG` counter shows how many rode in convoys.

### Trouble on the road

- **Breakdowns on the shoulder** are failed connections and lookups. Amber means no answer, and red means refused or a bad name. They grow when the same target keeps failing.
- **Red vehicles** are failed DNS lookups, ICMP errors, TCP resets and retransmissions: the same truck making the trip twice.
- **Glowing lanes** are busy lanes.

Click a vehicle or breakdown to see its details and spotlight its whole conversation. An HTTPS vehicle shows the server name when the capture includes it. Click empty road to clear.

## The dashboard

The **network status** pill turns amber or red and gives the reason, such as "TCP connections failing", "DNS failures", "packet loss", "broadcast storm" or "view incomplete". TCP, DNS and packet loss are judged over the last 60 seconds, so old incidents age out.

| Panel | What it tells you |
|---|---|
| Bandwidth | Traffic in and out, with a 60-second graph stacked by lane color |
| Protocols | The mix over the last 60 seconds |
| TCP health | Handshakes that were established, half-open (never answered: filtered port, dead host or scanner) or refused (closed port), plus open connections, resets, SYN retries, retransmissions and handshake time (median and p95) |
| DNS health | Lookups that resolved, returned NXDOMAIN or SERVFAIL, or timed out, and the median lookup time. Multicast discovery such as mDNS isn't counted as a timeout. |
| Top talkers | The five busiest hosts. Click one to spotlight everything that touches it. |

Click half-open, refused, RST, retransmissions, NXDOMAIN, SERVFAIL or timeouts to list the recent targets. A warning appears when broadcast and multicast frames pass 50 a second.

The counters at the top right show frames per second, vehicles, packets per second, merged packets (`MRG`), vehicles removed early to make room (`REC`) and packets the server dropped (`DRP`).

## Controls

| Action | Control |
|---|---|
| Orbit and zoom | Drag and scroll |
| Overview, top-down or gate camera | `1`, `2` or `3` |
| Chase the selected vehicle | `4` |
| Slow automatic orbit | `5` |
| Freeze the road in LIVE, while the statistics keep counting | `Space` |
| Play or pause in PCAP | `Space` |
| Skip 5 seconds in PCAP | `←` or `→` |
| Change replay speed, 0.25× to 16× | The speed menu |
| Hide or show the statistics | `H` or ◧ |
| Clear the selection | `Esc` |
| Save the view as a PNG | 📷 |
| Switch to the colorblind-safe palette | **CB**. Failures become vermillion instead of red, and this browser remembers your choice. |

The PCAP timeline is stacked by lane color. Red ticks mark resets and amber ticks mark DNS failures.

## Troubleshooting

- **"Capture thread exited immediately"**: Npcap is missing (Windows), or the server lacks root or `CAP_NET_RAW` (macOS and Linux). Demo traffic works without either.
- **Empty interface list**: the same cause. The page tries again for a few seconds after it loads.
- **Large captures**: the page reads the first 50,000 packets and tells you when it stopped early. The local server accepts files up to 250 MB, and its API can read up to 200,000 packets.
- **Blank page on a locked-down network**: the page needs Three.js and Tailwind from jsDelivr. Keep copies of them in the project if you need offline use.

## API

| Purpose | Route |
|---|---|
| List the interfaces that can capture | `GET /api/interfaces` |
| Stream packet summaries in 100 ms batches | `WS /ws/live?iface=…&bpf=…&demo=1` |
| Upload a capture and get a playback timeline as JSON | `POST /api/pcap?limit=50000` |
| Get the synthetic 90-second capture, parsed | `GET /api/sample` |
| Download that capture as a file | `GET /api/sample.pcap` |

A program connected to `/ws/live` can also send `{"type": "set_filter", "bpf": "…"}` to change the filter, or `{"type": "export_pcap"}` to get the packets held in memory as a `.pcap`. The page has no buttons for these.

## Architecture

FastAPI and Scapy run the server. The page is plain Three.js in ES modules, with no build step.

| Part | File |
|---|---|
| REST, WebSocket and static files | `backend/app.py` |
| One capture session per connected page | `backend/live.py` |
| Packet summaries, protocol classes, capture parsing and working out which host made the capture | `backend/packets.py` |
| Synthetic traffic for the demo stream and the sample capture | `backend/synth.py` |
| Startup, render loop and data sources | `frontend/src/main.js`, `sources.js` |
| Capture parser and synthetic traffic when there is no server | `frontend/src/browser_engine.js` |
| Protocols, lanes, colors and vehicle rules. The legend is generated from this file. | `frontend/src/config.js` |
| Lane scheduling, convoys, breakdowns and vehicle pools | `frontend/src/traffic.js`, `vehicles.js` |
| TCP and DNS health | `frontend/src/flows.js`, `dns.js` |
| Statistics, graphs and the replay clock | `frontend/src/stats.js`, `histogram.js`, `playback.js` |
| Road, cameras, click detection and dashboard | `frontend/src/highway.js`, `scene.js`, `picking.js`, `ui.js` |

The sample capture is built from real Scapy packets and then parsed again, so it also tests the parser from end to end.

Vehicles are GPU-instanced, and new ones reuse the slots of those that left. Typical load: 60–165 FPS with hundreds of active vehicles while taking in more than 800 packets a second.

The [`mesh/`](mesh/README.md) folder is a separate project: a Rust core and React Native bridge for a peer-to-peer mesh messenger.

## License

[MIT](LICENSE)
