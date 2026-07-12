#!/usr/bin/env python3
"""
dds_sniff.py - Lightweight RTPS/DDS troubleshooting tool for RTI Connext (6.1.x).

Wraps tshark to capture live traffic or parse a pcap, then logs and correlates:
  * SPDP participant discovery (GUID prefix, vendor, name, source address)
  * SEDP endpoint discovery (writer/reader GUIDs, topic, type, reliability, durability)
  * User traffic: DATA (seq numbers + gap detection), HEARTBEAT, ACKNACK (NACK detection), GAP
  * Final summary: participants, endpoints per topic, writer/reader match + QoS
    compatibility analysis, per-writer traffic stats, and a list of likely issues.

Examples:
  Live capture, domain 0, all traffic:
      sudo ./dds_sniff.py -i eth0 -d 0
  Live, only topic "SensorData", stop after 60s, log to file:
      sudo ./dds_sniff.py -i eth0 -d 42 --topic SensorData --duration 60 --log dds.log
  Analyze an existing capture:
      ./dds_sniff.py -r capture.pcapng
  Discovery problems only:
      ./dds_sniff.py -i eth0 -d 0 --discovery-only

Requires: tshark (wireshark-cli). Live capture needs capture privileges
(run via sudo, or add user to 'wireshark' group / set dumpcap capabilities).
"""

import argparse
import shutil
import signal
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime

# ---------------------------------------------------------------------------
# RTPS constants
# ---------------------------------------------------------------------------

# Well-known RTPS port mapping (RTI defaults): PB=7400 DG=250 PG=2
PB, DG, PG = 7400, 250, 2

SUBMSG_NAMES = {
    0x01: "PAD", 0x06: "ACKNACK", 0x07: "HEARTBEAT", 0x08: "GAP",
    0x09: "INFO_TS", 0x0C: "INFO_SRC", 0x0D: "INFO_REPLY_IP4",
    0x0E: "INFO_DST", 0x0F: "INFO_REPLY", 0x12: "NACK_FRAG",
    0x13: "HEARTBEAT_FRAG", 0x15: "DATA", 0x16: "DATA_FRAG",
}

# Builtin writer entity IDs
EID_SPDP_W = 0x000100C2          # participant announcements
EID_SEDP_PUB_W = 0x000003C2      # DataWriter announcements
EID_SEDP_SUB_W = 0x000004C2      # DataReader announcements
EID_PMSG_W = 0x000200C2          # participant liveliness messages
BUILTIN_WRITERS = {EID_SPDP_W, EID_SEDP_PUB_W, EID_SEDP_SUB_W, EID_PMSG_W}

VENDOR_NAMES = {0x0101: "RTI Connext", 0x0102: "OpenDDS", 0x0103: "OpenSplice",
                0x010F: "eProsima FastDDS", 0x0110: "Eclipse CycloneDDS"}
RELIABILITY = {1: "BEST_EFFORT", 2: "RELIABLE"}
DURABILITY = {0: "VOLATILE", 1: "TRANSIENT_LOCAL", 2: "TRANSIENT", 3: "PERSISTENT"}

# tshark fields we extract (order matters - parsed positionally)
FIELDS = [
    "frame.time_epoch",
    "ip.src", "udp.srcport", "ip.dst", "udp.dstport",
    "rtps.domain_id",
    "rtps.guidPrefix.src", "rtps.guidPrefix.dst",
    "rtps.sm.id",
    "rtps.sm.wrEntityId", "rtps.sm.rdEntityId", "rtps.sm.seqNumber",
    "rtps.param.participant_guid", "rtps.param.endpoint_guid",
    "rtps.param.topicName", "rtps.param.typeName",
    "rtps.param.entityName", "rtps.param.roleName",
    "rtps.reliability_kind", "rtps.durability", "rtps.param.partition",
    "rtps.heartbeat_count", "rtps.acknack.count", "rtps.bitmap.num_bits",
    "rtps.vendorId",
]
F = {name: i for i, name in enumerate(FIELDS)}
SEP, AGG = "|", ";"

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

participants = {}    # guid_prefix -> dict
writers = {}         # full guid -> dict (from SEDP)
readers = {}         # full guid -> dict (from SEDP)
traffic = defaultdict(lambda: {  # writer full guid -> stats
    "data": 0, "first_seq": None, "last_seq": None, "seqs_seen": 0,
    "gaps": 0, "out_of_order": 0, "hb": 0, "gap_sm": 0,
    "nacks": 0, "acknacks": 0, "last_seen": 0.0})
issues = []
log_fh = None
stop_requested = False


def log(ts, msg):
    stamp = datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3] if ts else "--:--:--"
    line = f"[{stamp}] {msg}"
    print(line, flush=True)
    if log_fh:
        log_fh.write(line + "\n")


def note_issue(msg):
    if msg not in issues:
        issues.append(msg)


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def split_multi(v):
    return v.split(AGG) if v else []


def to_ints(v, base=0):
    out = []
    for x in split_multi(v):
        try:
            out.append(int(x, base))
        except ValueError:
            pass
    return out


def clean_guid(raw):
    """Normalize tshark byte-sequence GUIDs ('01:0f:22:...' or hex) -> lowercase hex."""
    return raw.replace(":", "").replace("0x", "").lower()


def fmt_eid(eid):
    return f"{eid:08x}"


def short(prefix):
    return prefix[:8] + ".." + prefix[-4:] if len(prefix) > 14 else prefix


def participant(prefix, ts=None, addr=None):
    p = participants.setdefault(prefix, {
        "name": None, "role": None, "vendor": None, "addrs": set(),
        "first_seen": ts or 0, "last_seen": ts or 0})
    if ts:
        p["last_seen"] = max(p["last_seen"], ts)
    if addr:
        p["addrs"].add(addr)
    return p


# ---------------------------------------------------------------------------
# Packet handling
# ---------------------------------------------------------------------------

def handle_packet(cols, args):
    ts = float(cols[F["frame.time_epoch"]] or 0)
    src, sport = cols[F["ip.src"]], cols[F["udp.srcport"]]
    dst, dport = cols[F["ip.dst"]], cols[F["udp.dstport"]]
    prefix = clean_guid(cols[F["rtps.guidPrefix.src"]].split(AGG)[0]) \
        if cols[F["rtps.guidPrefix.src"]] else ""
    dst_prefix = clean_guid(cols[F["rtps.guidPrefix.dst"]].split(AGG)[0]) \
        if cols[F["rtps.guidPrefix.dst"]] else ""
    sm_ids = to_ints(cols[F["rtps.sm.id"]], 0)
    wr_eids = to_ints(cols[F["rtps.sm.wrEntityId"]], 0)
    seqs = to_ints(cols[F["rtps.sm.seqNumber"]], 10)
    topic = cols[F["rtps.param.topicName"]]
    typename = cols[F["rtps.param.typeName"]]

    if args.guid_prefix and args.guid_prefix.lower() not in prefix:
        return
    if prefix:
        participant(prefix, ts, f"{src}:{sport}")

    wr_set = set(wr_eids)

    # ---- SPDP: participant announcement ----
    if EID_SPDP_W in wr_set or cols[F["rtps.param.participant_guid"]]:
        p = participant(prefix, ts, f"{src}:{sport}")
        newly = p["name"] is None and p["vendor"] is None
        for name in split_multi(cols[F["rtps.param.entityName"]]):
            p["name"] = name
        for role in split_multi(cols[F["rtps.param.roleName"]]):
            p["role"] = role
        vids = to_ints(cols[F["rtps.vendorId"]], 0)
        if vids:
            p["vendor"] = VENDOR_NAMES.get(vids[0], f"vendor 0x{vids[0]:04x}")
        if newly and (p["name"] or p["vendor"]):
            log(ts, f"DISCOVERY  SPDP participant {short(prefix)} from {src} "
                    f"name={p['name']!r} role={p['role']!r} vendor={p['vendor']}")
        return

    # ---- SEDP: endpoint announcement ----
    if (EID_SEDP_PUB_W in wr_set or EID_SEDP_SUB_W in wr_set) and topic:
        is_writer = EID_SEDP_PUB_W in wr_set
        table = writers if is_writer else readers
        eguid = clean_guid(cols[F["rtps.param.endpoint_guid"]].split(AGG)[0]) \
            if cols[F["rtps.param.endpoint_guid"]] else f"{prefix}:?"
        rel = to_ints(cols[F["rtps.reliability_kind"]], 0)
        dur = to_ints(cols[F["rtps.durability"]], 0)
        info = {
            "topic": topic.split(AGG)[0], "type": typename.split(AGG)[0] if typename else "?",
            "prefix": prefix,
            "reliability": rel[0] if rel else None,
            "durability": dur[0] if dur else None,
            "partition": cols[F["rtps.param.partition"]] or None,
            "ts": ts,
        }
        if args.topic and args.topic not in info["topic"]:
            return
        if eguid not in table:
            table[eguid] = info
            kind = "WRITER" if is_writer else "READER"
            log(ts, f"DISCOVERY  SEDP {kind} topic={info['topic']!r} type={info['type']!r} "
                    f"guid={eguid} rel={RELIABILITY.get(info['reliability'], '?')} "
                    f"dur={DURABILITY.get(info['durability'], '?')}"
                    + (f" partition={info['partition']!r}" if info["partition"] else ""))
        return

    if args.discovery_only:
        return
    # Ignore participant-message liveliness chatter unless verbose
    if wr_set and wr_set <= BUILTIN_WRITERS:
        return

    # ---- User traffic ----
    user_eids = [e for e in wr_eids if e not in BUILTIN_WRITERS]
    if not user_eids:
        return
    weid = user_eids[0]
    # DATA/HEARTBEAT/GAP come FROM the writer -> writer guid = src prefix + eid.
    # ACKNACK/NACK_FRAG come from the reader and address the writer via the
    # INFO_DST destination prefix.
    from_reader = any(s in (0x06, 0x12) for s in sm_ids)
    wprefix = dst_prefix if (from_reader and dst_prefix) else prefix
    wguid = f"{wprefix}{fmt_eid(weid)}"

    # topic filter: only show traffic for writers we can attribute to the topic
    if args.topic:
        known = writers.get(wguid)
        if known and args.topic not in known["topic"]:
            return

    st = traffic[wguid]
    st["last_seen"] = ts
    tname = writers.get(wguid, {}).get("topic", "?")

    seq_i = 0
    for smid in sm_ids:
        name = SUBMSG_NAMES.get(smid, f"VENDOR(0x{smid:02x})")
        if name in ("DATA", "DATA_FRAG"):
            st["data"] += 1
            if seq_i < len(seqs):
                s = seqs[seq_i]; seq_i += 1
                if st["first_seq"] is None:
                    st["first_seq"] = s
                if st["last_seq"] is not None:
                    if s > st["last_seq"] + 1:
                        st["gaps"] += s - st["last_seq"] - 1
                        log(ts, f"!! SEQ GAP  writer={wguid} topic={tname!r} "
                                f"jumped {st['last_seq']} -> {s} "
                                f"({s - st['last_seq'] - 1} missing)")
                    elif s < st["last_seq"]:
                        st["out_of_order"] += 1
                st["last_seq"] = max(st["last_seq"] or 0, s)
                st["seqs_seen"] += 1
                if args.verbose:
                    log(ts, f"DATA       writer={wguid} topic={tname!r} seq={s} "
                            f"{src}:{sport} -> {dst}:{dport}")
        elif name == "HEARTBEAT":
            st["hb"] += 1
            # HEARTBEAT carries first/last available seq (two seqNumber values)
            if seq_i + 1 < len(seqs):
                seq_i += 2
            if args.verbose:
                log(ts, f"HEARTBEAT  writer={wguid} topic={tname!r} "
                        f"{src}:{sport} -> {dst}:{dport}")
        elif name == "ACKNACK":
            st["acknacks"] += 1
            numbits = to_ints(cols[F["rtps.bitmap.num_bits"]], 10)
            if any(n > 0 for n in numbits):
                st["nacks"] += 1
                log(ts, f"!! NACK     reader at {src} NACKing writer={wguid} "
                        f"topic={tname!r} (numBits={max(numbits)}) - "
                        f"samples lost/late on the wire")
            elif args.verbose:
                log(ts, f"ACKNACK    reader@{src} -> writer={wguid} (all acked)")
        elif name == "GAP":
            st["gap_sm"] += 1
            if args.verbose:
                log(ts, f"GAP        writer={wguid} topic={tname!r} "
                        f"(writer declared irrelevant/filtered samples)")


# ---------------------------------------------------------------------------
# Summary / analysis
# ---------------------------------------------------------------------------

def qos_compatible(w, r):
    problems = []
    if w["reliability"] == 1 and r["reliability"] == 2:
        problems.append("reader RELIABLE vs writer BEST_EFFORT")
    if (w["durability"] is not None and r["durability"] is not None
            and r["durability"] > w["durability"]):
        problems.append(f"reader {DURABILITY.get(r['durability'])} vs "
                        f"writer {DURABILITY.get(w['durability'])}")
    return problems


def print_summary():
    line = "=" * 78
    out = [line, "SUMMARY", line]

    out.append(f"\nPARTICIPANTS ({len(participants)}):")
    for pfx, p in sorted(participants.items()):
        out.append(f"  {pfx}  name={p['name']!r} role={p['role']!r} "
                   f"vendor={p['vendor']}  addrs={', '.join(sorted(p['addrs'])) or '?'}")

    topics = defaultdict(lambda: {"w": [], "r": []})
    for g, w in writers.items():
        topics[w["topic"]]["w"].append((g, w))
    for g, r in readers.items():
        topics[r["topic"]]["r"].append((g, r))

    out.append(f"\nTOPICS ({len(topics)}):")
    for t, ep in sorted(topics.items()):
        out.append(f"  topic {t!r}")
        for g, w in ep["w"]:
            st = traffic.get(g)
            stats = (f"  [DATA={st['data']} seq {st['first_seq']}..{st['last_seq']} "
                     f"gaps={st['gaps']} nacks={st['nacks']}]") if st else "  [no traffic seen]"
            out.append(f"    W {g} ({short(w['prefix'])}) "
                       f"rel={RELIABILITY.get(w['reliability'], '?')} "
                       f"dur={DURABILITY.get(w['durability'], '?')}{stats}")
        for g, r in ep["r"]:
            out.append(f"    R {g} ({short(r['prefix'])}) "
                       f"rel={RELIABILITY.get(r['reliability'], '?')} "
                       f"dur={DURABILITY.get(r['durability'], '?')}")

        # match analysis
        if ep["w"] and not ep["r"]:
            note_issue(f"topic {t!r}: writer(s) announced but NO reader discovered")
        if ep["r"] and not ep["w"]:
            note_issue(f"topic {t!r}: reader(s) announced but NO writer discovered")
        for wg, w in ep["w"]:
            for rg, r in ep["r"]:
                for prob in qos_compatible(w, r):
                    note_issue(f"topic {t!r}: QoS INCOMPATIBLE ({prob}) "
                               f"writer={wg} reader={rg}")
                if w["prefix"] != r["prefix"]:
                    st = traffic.get(wg)
                    if st and st["data"] and st["acknacks"] == 0 and w["reliability"] == 2:
                        note_issue(f"topic {t!r}: reliable writer {wg} sending DATA but "
                                   f"no ACKNACKs seen from remote reader - possible "
                                   f"one-way connectivity (check firewall/routes back "
                                   f"to the writer)")

    # participants that never cross-appeared
    if len(participants) == 1:
        note_issue("only ONE participant seen on this capture - if you expected two "
                   "apps, the other side's discovery traffic is not reaching this "
                   "network segment (check domain ID, multicast, NDDS_DISCOVERY_PEERS, "
                   "firewall UDP 7400+)")

    unattributed = [g for g in traffic if g not in writers]
    for g in unattributed:
        note_issue(f"user DATA from writer {g} whose SEDP announcement was never "
                   f"captured (capture started late, or discovery on another "
                   f"interface/transport)")

    out.append(f"\nPOTENTIAL ISSUES ({len(issues)}):")
    out.extend(f"  - {i}" for i in issues) if issues else out.append("  none detected")
    out.append(line)

    text = "\n".join(out)
    print(text, flush=True)
    if log_fh:
        log_fh.write(text + "\n")


# ---------------------------------------------------------------------------
# tshark invocation
# ---------------------------------------------------------------------------

def domain_port_filter(domain):
    lo = PB + DG * domain
    return f"udp portrange {lo}-{lo + DG - 1}"


def build_cmd(args):
    tshark = args.tshark or shutil.which("tshark")
    if not tshark:
        sys.exit("ERROR: tshark not found. Install with: sudo apt install tshark "
                 "(or wireshark-cli)")
    cmd = [tshark]
    if args.pcap:
        cmd += ["-r", args.pcap]
    else:
        cmd += ["-i", args.interface, "-l"]
        if args.domain is not None:
            cmd += ["-f", domain_port_filter(args.domain)]
        if args.duration:
            cmd += ["-a", f"duration:{args.duration}"]
    cmd += ["-Y", "rtps", "-T", "fields",
            "-E", f"separator={SEP}", "-E", f"aggregator={AGG}",
            "-E", "occurrence=a"]
    for f in FIELDS:
        cmd += ["-e", f]
    return cmd


def main():
    global log_fh, stop_requested
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("-i", "--interface", help="interface for live capture (e.g. eth0, any)")
    src.add_argument("-r", "--pcap", help="analyze an existing pcap/pcapng file")
    ap.add_argument("-d", "--domain", type=int, default=None,
                    help="DDS domain ID - narrows live capture to that domain's "
                         "UDP port range (7400+250*domain)")
    ap.add_argument("--topic", help="only report user traffic for topics containing "
                                    "this substring")
    ap.add_argument("--guid-prefix", help="only report packets whose source GUID "
                                          "prefix contains this hex substring")
    ap.add_argument("--discovery-only", action="store_true",
                    help="log discovery traffic only")
    ap.add_argument("--duration", type=int, help="stop live capture after N seconds")
    ap.add_argument("--log", help="also write output to this file")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="log every DATA/HEARTBEAT/ACKNACK, not just anomalies")
    ap.add_argument("--tshark", help="path to tshark binary")
    args = ap.parse_args()

    if args.log:
        log_fh = open(args.log, "a")

    cmd = build_cmd(args)
    mode = f"pcap {args.pcap}" if args.pcap else \
           f"live on {args.interface}" + (f" (domain {args.domain}, filter "
           f"'{domain_port_filter(args.domain)}')" if args.domain is not None else "")
    log(time.time(), f"dds_sniff starting: {mode}. Ctrl-C for summary.")

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1)

    def on_sigint(_sig, _frm):
        global stop_requested
        stop_requested = True
        proc.terminate()
    signal.signal(signal.SIGINT, on_sigint)

    npkts = 0
    try:
        for raw in proc.stdout:
            cols = raw.rstrip("\n").split(SEP)
            if len(cols) < len(FIELDS):
                cols += [""] * (len(FIELDS) - len(cols))
            try:
                handle_packet(cols, args)
                npkts += 1
            except Exception as e:  # never die mid-capture on a weird packet
                log(0, f"parse error ({e}) on: {raw[:120]!r}")
    finally:
        proc.wait()
        err = proc.stderr.read()
        if proc.returncode not in (0, -15, -2, 255) and not stop_requested:
            print(f"tshark exited with {proc.returncode}:\n{err}", file=sys.stderr)
            if "permission" in err.lower() or "permitted" in err.lower():
                print("Hint: live capture needs privileges - run with sudo, or: "
                      "sudo usermod -aG wireshark $USER (then re-login)",
                      file=sys.stderr)
        log(time.time(), f"processed {npkts} RTPS packets")
        print_summary()
        if log_fh:
            log_fh.close()


if __name__ == "__main__":
    main()
