# dds_sniff.py — RTPS/DDS troubleshooting via tshark

Single-file Python 3 (stdlib only). Wraps tshark to log and correlate RTI Connext 6.1.x
RTPS traffic: discovery (SPDP/SEDP GUIDs, topics, types, QoS) and user data
(DATA seq numbers, HEARTBEAT, ACKNACK/NACK, GAP), ending with a match/QoS/traffic
summary and a list of likely issues.

## Setup (each node)

```bash
sudo apt install tshark          # or wireshark-cli on RHEL-family
sudo usermod -aG wireshark $USER # optional: capture without sudo (re-login)
chmod +x dds_sniff.py
```

## Usage

```bash
sudo ./dds_sniff.py -i eth0 -d 0                 # live, domain 0
sudo ./dds_sniff.py -i any -d 42 --topic Sensor  # domain 42, topic substring
sudo ./dds_sniff.py -i eth0 -d 0 --duration 60 --log node1.log
./dds_sniff.py -r capture.pcapng                 # offline pcap analysis
./dds_sniff.py -i eth0 -d 0 --discovery-only     # "why don't they match?"
./dds_sniff.py -i eth0 -d 0 -v                   # log every DATA/HB/ACKNACK
```

`-d/--domain` narrows live capture to that domain's UDP range
(7400 + 250*domain … +249, RTI default port mapping). Omit it to capture all
RTPS traffic tshark sees.

## Two-node workflow

1. Run the script on **both** nodes simultaneously (same domain, `--duration 60`, `--log`).
2. Restart the app under test so its discovery traffic is captured.
3. Compare the two summaries:
   - Participant missing on one side → discovery not arriving: wrong domain ID,
     multicast blocked (check `239.255.0.1` and UDP 7400/7401), firewall, or
     `NDDS_DISCOVERY_PEERS` not pointing at the other node.
   - Both participants + both endpoints seen but "QoS INCOMPATIBLE" → fix
     reliability/durability in QoS profiles.
   - Writer sends DATA but no ACKNACK ever returns → one-way connectivity
     (return path blocked).
   - `!! SEQ GAP` / `!! NACK` lines → loss on the wire: NIC drops, IP
     fragmentation of large samples (check `message_size_max`), or receive
     buffer sizing.
4. Keep the pcap for Wireshark deep-dives: capture in parallel with
   `sudo tcpdump -i eth0 -w dds.pcap udp portrange 7400-7649`, then re-run
   `./dds_sniff.py -r dds.pcap`.

## What the GUIDs mean

Full GUID = 12-byte participant prefix + 4-byte entity ID. The prefix identifies
the participant (process); RTI encodes host/app/instance IDs in it. Entity IDs
ending in `c2/c7` are builtin discovery endpoints; user writers/readers typically
end in `02/03` / `07/04`. The summary prints writer/reader GUIDs so you can match
them against RTI Admin Console or Monitor output.

## Notes

- Field names used are stable across Wireshark 2.x–4.x RTPS dissectors.
- Script never modifies traffic; it is read-only (tshark capture).
- For RTPS over TCP or secure (encrypted) DDS the payload is not dissectable;
  this tool targets the default UDPv4 transport, unencrypted or with
  discovery-only visibility.
