# Simple ARP Spoofing

A small Windows command-line tool that cuts a single LAN device off the
network by poisoning its ARP cache and the gateway's. It repeatedly tells
the target that this machine is the gateway, and tells the gateway that this
machine is the target, so traffic between them stops reaching its real
destination. Press Ctrl+C to restore both ARP tables and hand connectivity
back.

## Warning

Run this only against devices and networks you own or have written
permission to test. ARP spoofing disrupts other people's traffic and is
illegal on networks you are not authorized to use.

## Requirements

- Windows
- Python 3
- [Npcap](https://npcap.com/) installed in "WinPcap API-compatible" mode
- [scapy](https://scapy.net/): `pip install scapy`
- An Administrator terminal (the tool exits if not elevated)

## Usage

```
python arp_spoof.py <TARGET_IP> <GATEWAY_IP> [options]
```

Example, cutting off 192.168.1.50 behind gateway 192.168.1.1:

```
python arp_spoof.py 192.168.1.50 192.168.1.1
```

### Options

| Option | Description |
| --- | --- |
| `-i`, `--iface` | Network interface to use (auto-detected if omitted) |
| `-t`, `--interval` | Seconds between ARP bursts (default 1.5; lower it if the target recovers) |
| `--mac` | Target MAC address, skips auto-detection |
| `--gateway-mac` | Gateway MAC address, skips auto-detection |

If the tool cannot resolve a MAC automatically, it prints a short
diagnostic (ping results, the ARP table, and the interfaces scapy sees) and
tells you to pass the address with `--mac` or `--gateway-mac`.

## How it works

1. Flush the local ARP cache and resolve the target and gateway MAC
   addresses.
2. Every interval, send forged ARP replies: one telling the target that the
   gateway is at this machine's MAC, one telling the gateway that the target
   is at this machine's MAC.
3. On Ctrl+C, send the real MAC mappings back to both sides so their ARP
   tables recover.

## License

Released under the [MIT License](LICENSE).
