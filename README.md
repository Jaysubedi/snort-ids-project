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
```

| SID | Detects | How it works |
| --- | --- | --- |
| 1000001 | ICMP ping (host discovery) | Matches only ICMP Echo Requests (`itype:8`), ignoring replies and IPv6 housekeeping traffic |
| 1000002 | TCP SYN port scan | Alerts when one source sends more than 20 SYN-only packets within 5 seconds, which normal users never do |

---

## Alert tuning

File: [`config/threshold.conf`](config/threshold.conf)

```
suppress gen_id 1, sig_id 1917, track by_src, ip 192.168.56.1
suppress gen_id 1, sig_id 527
event_filter gen_id 1, sig_id 1000002, type limit, track by_src, count 1, seconds 60
```

- **Rule 1917 (UPnP discovery)** was firing every two minutes on the Windows host's normal device discovery. Suppressed for that host.
- **Rule 527 (same SRC/DST)** was firing on normal DHCP and IPv6 start-up traffic when VMs booted. Suppressed.
- **Rule 1000002** originally produced roughly 980 alerts for a single nmap scan (one per packet after the threshold). An `event_filter` limits it to one alert per attacker per minute.

The **rule** decides *when* traffic is an attack; **threshold.conf** decides *how many alerts* an analyst sees.

---

## Results so far

| Attack (from Kali) | Command | Detected? | Notes |
| --- | --- | --- | --- |
| Ping | `ping -c 4 192.168.56.103` | Yes, rule 1000001 | 4 alerts, one per echo request (after tuning with `itype:8`) |
| SYN port scan | `sudo nmap -sS 192.168.56.103` | Yes, rule 1000002 | 1 alert after tuning; community rules 1418/1421 also flagged SNMP port probes from the same scan |

### Observations

- **An idle network is noisy.** Before any attack, Snort raised around 30 alerts from normal traffic (Windows UPnP, DHCP, IPv6 neighbour discovery). Identifying these as false positives was the first analysis task.
- **Scan fingerprint:** the nmap SYN scan used one fixed source port (57356) against hundreds of random destination ports within milliseconds, a clear sign of automated scanning.
- **Correlation:** the custom scan alert and two community SNMP alerts came from the same source in the same second, so in a SOC they would be grouped as one incident.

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
```

Only run these tests in an isolated lab on machines you own.

---

## Roadmap

- [x] Install and configure Snort
- [x] Build an isolated attack lab (Kali + Ubuntu, host-only network)
- [x] Detect ICMP ping and TCP SYN port scans
- [x] Identify and suppress false positives
- [ ] Detect XMAS and NULL scans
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
