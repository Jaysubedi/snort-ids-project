# Snort IDS Lab: Network Intrusion Detection with a GUI Dashboard

A hands-on network intrusion detection project built with **Snort 2.9.20** on Ubuntu 24.04. Attacks are launched from a Kali Linux machine in an isolated virtual lab, custom Snort rules detect them, Wireshark is used to analyse the traffic, and a Python dashboard (in progress) will present the alerts for an analyst.

The goal is to practise the core work of a SOC analyst: detecting attacks, investigating alerts, and tuning out false positives.

---

## Lab architecture

| Machine | Role | Lab IP | Interfaces |
| --- | --- | --- | --- |
| Ubuntu 24.04 (VirtualBox) | Snort sensor and target | 192.168.56.103 | `enp0s3` NAT (internet), `enp0s8` host-only (lab) |
| Kali Linux (VirtualBox) | Attacker | 192.168.56.102 | NAT + host-only |
| Windows host | VirtualBox host | 192.168.56.1 | Host-only adapter |

The VMs share a VirtualBox **host-only network (192.168.56.0/24)**, so attack traffic stays inside the lab and never reaches a real network.

```
   Kali (attacker)                 Ubuntu (Snort IDS + target)
  192.168.56.102  ───────────────▶  192.168.56.103
                    host-only        Snort listening on enp0s8
                    network
```

---

## Tools

- **Snort 2.9.20**: signature-based network IDS
- **Wireshark / tcpdump**: packet capture and analysis
- **Kali Linux tools**: nmap, ping (more to come: hydra, hping3, curl)
- **VirtualBox**: isolated lab environment
- **Python** (planned): GUI dashboard for alerts

---

## Custom detection rules

File: [`rules/local.rules`](rules/local.rules)

```
alert icmp any any -> $HOME_NET any (msg:"ICMP Ping detected"; itype:8; sid:1000001; rev:2;)
alert tcp any any -> $HOME_NET any (msg:"Possible TCP SYN port scan"; flags:S; detection_filter:track by_src, count 20, seconds 5; sid:1000002; rev:3;)
alert tcp any any -> $HOME_NET any (msg:"XMAS scan detected"; flags:FPU; sid:1000003; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"NULL scan detected"; flags:0; sid:1000004; rev:1;)
```

| SID | Detects | How it works |
| --- | --- | --- |
| 1000001 | ICMP ping (host discovery) | Matches only ICMP Echo Requests (`itype:8`), ignoring replies and IPv6 housekeeping traffic |
| 1000002 | TCP SYN port scan | Alerts when one source sends more than 20 SYN-only packets within 5 seconds, which normal users never do |
| 1000003 | XMAS scan | Matches packets with exactly FIN + PSH + URG set. Legitimate traffic never uses this combination, so one packet is enough |
| 1000004 | NULL scan | Matches TCP packets with no flags at all, which are never legitimate |

---

## Alert tuning

File: [`config/threshold.conf`](config/threshold.conf)

```
suppress gen_id 1, sig_id 1917, track by_src, ip 192.168.56.1
suppress gen_id 1, sig_id 527
event_filter gen_id 1, sig_id 1000002, type limit, track by_src, count 1, seconds 60
event_filter gen_id 1, sig_id 1000003, type limit, track by_src, count 1, seconds 60
event_filter gen_id 1, sig_id 1000004, type limit, track by_src, count 1, seconds 60
event_filter gen_id 1, sig_id 1228, type limit, track by_src, count 1, seconds 60
event_filter gen_id 1, sig_id 623, type limit, track by_src, count 1, seconds 60
```

- **Rule 1917 (UPnP discovery)** was firing every two minutes on the Windows host's normal device discovery. Suppressed for that host.
- **Rule 527 (same SRC/DST)** was firing on normal DHCP and IPv6 start-up traffic when VMs booted. Suppressed.
- **Rule 1000002** originally produced roughly 980 alerts for a single nmap scan (one per packet after the threshold). An `event_filter` limits it to one alert per attacker per minute.
- **Rules 1000003 and 1000004** (XMAS/NULL) and the community rules **1228** (SCAN nmap XMAS) and **623** (SCAN NULL) fired once per scan packet, about 1,000 alerts per scan. Each is limited to one alert per attacker per minute. Detection is unchanged; only repeated alerts are dropped.

**Trade-off:** the limited alerts are not written to the log, so the alert no longer shows how many packets matched. The full count is still available from a packet capture (Wireshark), and the planned GUI could group raw alerts with a count instead.

The **rule** decides *when* traffic is an attack; **threshold.conf** decides *how many alerts* an analyst sees.

---

## Results so far

| Attack (from Kali) | Command | Detected? | Notes |
| --- | --- | --- | --- |
| Ping | `ping -c 4 192.168.56.103` | Yes, rule 1000001 | 4 alerts, one per echo request (after tuning with `itype:8`) |
| SYN port scan | `sudo nmap -sS 192.168.56.103` | Yes, rule 1000002 | 1 alert after tuning; community rules 1418/1421 also flagged SNMP port probes from the same scan |
| XMAS scan | `sudo nmap -sX 192.168.56.103` | Yes, rule 1000003 and community rule 1228 | 4 alerts after tuning (custom, community, and two SNMP side effects), down from about 1,000 |
| NULL scan | `sudo nmap -sN 192.168.56.103` | Yes, rule 1000004 only | Community rule 623 **missed** it (see below) |

### Observations

- **An idle network is noisy.** Before any attack, Snort raised around 30 alerts from normal traffic (Windows UPnP, DHCP, IPv6 neighbour discovery). Identifying these as false positives was the first analysis task.
- **Scan fingerprint:** the nmap SYN scan used one fixed source port (57356) against hundreds of random destination ports within milliseconds, a clear sign of automated scanning.
- **Correlation:** the custom scan alert and two community SNMP alerts came from the same source in the same second, so in a SOC they would be grouped as one incident.
- **All 1,000 scanned ports were closed.** nmap reported `1000 closed tcp ports (reset)`: every port answered with RST, exactly as RFC 793 requires for closed ports. Snort still alerted, because an IDS detects the attempt, not whether it succeeds.
- **Timestamps line up across machines.** Kali logged the scan at `06:53 -0500` and Snort at `17:38` (UTC+05:45). Both are 11:53 UTC, which is why analysts normalise all logs to UTC before correlating them.

### Finding: an outdated community rule missed the NULL scan

The built-in rule for NULL scans is:

```
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SCAN NULL"; flow:stateless; ack:0; flags:0; seq:0; reference:arachnids,4; classtype:attempted-recon; sid:623; rev:6;)
```

It requires the TCP **sequence and acknowledgment numbers to be 0** as well as no flags. That matched older scanning tools, but modern nmap uses random sequence numbers, so the rule never fired: a **false negative**. The custom rule 1000004 checks only `flags:0`, the behaviour that actually defines a NULL scan, and detected it.

Lesson: rules that depend on incidental details miss variations of an attack, and default rule sets need review rather than blind trust.

---

## Screenshots

Evidence from the lab is in the [`screenshots/`](screenshots/) folder.

---

## How to reproduce

```bash
# Install Snort on Ubuntu
sudo apt update && sudo apt install snort -y

# Add the custom rules
sudo nano /etc/snort/rules/local.rules

# Validate the configuration
sudo snort -T -c /etc/snort/snort.conf -i enp0s8

# Run Snort with alerts on screen
sudo snort -A console -q -c /etc/snort/snort.conf -i enp0s8

# From Kali, generate test traffic
ping -c 4 192.168.56.103
sudo nmap -sS 192.168.56.103
sudo nmap -sX 192.168.56.103
sudo nmap -sN 192.168.56.103
```

Only run these tests in an isolated lab on machines you own.

---

## Roadmap

- [x] Install and configure Snort
- [x] Build an isolated attack lab (Kali + Ubuntu, host-only network)
- [x] Detect ICMP ping and TCP SYN port scans
- [x] Identify and suppress false positives
- [x] Detect XMAS and NULL scans
- [ ] Detect SSH brute force (hydra)
- [ ] Detect SYN flood (hping3)
- [ ] Detect web attacks (SQL injection, XSS)
- [ ] Wireshark analysis of each attack
- [ ] Log alerts to file and build the Python GUI dashboard
- [ ] Map detections to MITRE ATT&CK
- [ ] Forward alerts to Splunk

---

## Author

**Jay Subedi**, IT graduate focusing on networking and cybersecurity, building hands-on SOC analyst skills.
