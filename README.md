# Wireshark Network Traffic Analysis and DNS Tunneling Investigation

## Project Overview

I created this project to gain hands-on experience in network traffic analysis and understand how a SOC analyst can investigate suspicious network communication using Wireshark.

I started by capturing live network traffic and examining different network protocols. After understanding the basic packet structures and display filters, I moved on to a DNS tunneling investigation, where I analyzed suspicious DNS queries, investigated encoded-looking data and developed a behaviour-based detection filter.

## Project Objectives

- Capture and analyze live network traffic.
- Understand different network protocols and their header fields.
- Identify potentially suspicious network behaviour.
- Investigate possible DNS tunneling activity.
- Analyze encoded data and Shannon entropy.
- Develop and validate a network detection filter.
- Document investigation findings and recommended response actions.

## Tools and Lab Environment

| Component | Details |
|---|---|
| Operating System | Kali Linux |
| Virtualization | VMware |
| Wireshark Version | 4.6.6 |
| Network Interface | eth0 |
| Network Analysis | Wireshark, TShark |
| Data Analysis | Python 3 |
| Supporting Tools | dumpcap, capinfos, sha256sum, dig, curl, base32, xxd |

## Investigation Workflow

![Wireshark Investigation Workflow](diagrams/wireshark-investigation-workflow.png)

1. Lab setup and network traffic capture.
2. Network protocol and packet header analysis.
3. Wireshark display filter practice.
4. Normal DNS traffic analysis.
5. Suspicious DNS traffic investigation.
6. Base32 decoding and entropy analysis.
7. Traffic timing and behavioural analysis.
8. Identification of potential indicators of compromise.
9. Detection filter development and validation.
10. MITRE ATT&CK mapping and investigation documentation.

## Part 1 — Network Protocol Analysis

In the first part of this project, I captured network traffic and examined the following protocols:

| Protocol | Analysis Performed |
|---|---|
| Ethernet | MAC addresses and Ethernet frame structure |
| ARP | Request, reply, neighbour table and gateway conflict checks |
| IPv4 | IP header fields and packet addressing |
| ICMP | Echo requests, replies and connectivity analysis |
| TCP | Header fields and three-way handshake |
| UDP | Header structure and DNS communication |
| DNS | Query and response analysis |

### TCP Three-Way Handshake

![TCP Three-Way Handshake](screenshots/tcp-three-way-handshake.png)

I also practiced using protocol-based display filters and logical operators to isolate relevant network traffic.

**Detailed Report:** [Network Protocol Analysis](reports/network-protocol-analysis.md)

## Part 2 — DNS Tunneling Investigation

After analyzing normal DNS traffic, I investigated a suspicious lab packet capture containing repeated DNS TXT queries with unusually long subdomains.

I used Wireshark and TShark to examine the traffic and Python to analyze the character distribution and Shannon entropy of the extracted subdomains.

### Key Findings

| Indicator | Observed Result |
|---|---|
| Total Captured Packets | 104 |
| Total DNS Queries | 52 |
| Suspicious DNS Queries | 48 |
| Suspicious Query Percentage | 92.3% |
| Suspicious Domain | datasync-cdn.net |
| Source IP Address | 10.0.5.23 |
| DNS Responder | 10.0.5.1 |
| Query Type | TXT (16) |
| Full Query Name Length | 83 characters |
| Encoded-Looking Label Length | 58 characters |
| Possible Encoding | Base32 |
| Shannon Entropy | 4.9904 bits per character |
| Sequence Identifiers | 0000–002f |
| TXT Response | ok |
| Response TTL | 1 second |

### Suspicious DNS Traffic

![Suspicious DNS Traffic](screenshots/45-dns-tunneling-suspicious-domain-filtered.png)

### Shannon Entropy Analysis

![Shannon Entropy Analysis](screenshots/dns-tunneling-payload-entropy-analysis.png)

### Traffic Timing Analysis

![DNS Query Frequency](screenshots/dns-tunneling-query-frequency.png)

The combination of long subdomains, high entropy, sequential identifiers and repeated acknowledgement-like responses suggested possible DNS tunneling activity.

However, I could not confirm actual data exfiltration or determine the original content of the transmitted data from the packet capture alone.

## Detection and Validation

Based on my investigation findings, I developed the following Wireshark display filter to identify similar suspicious DNS queries without relying on a specific domain name.

```
dns && dns.flags.response == 0 && dns.qry.type == 16 && len(dns.qry.name) > 50
```

### Detection Results

| Validation Metric | Result |
|---|---|
| Expected Suspicious Queries | 48 |
| Detected Suspicious Queries | 48 |
| Missed Suspicious Queries | 0 |
| Other Queries Matched in Suspicious Capture | 0 |
| Matches in Normal DNS Capture | 0 |

### Behaviour-Based Detection

![Behaviour-Based Detection](screenshots/dns-tunneling-behavioral-detection.png)

### False-Positive Validation

![False-Positive Validation](screenshots/dns-tunneling-false-positive-validation.png)

The filter successfully identified the suspicious queries within my lab captures. However, further testing would be required before using this approach in a production SOC environment.

## MITRE ATT&CK Mapping

| Technique ID | Technique | Tactic |
|---|---|---|
| T1071.004 | Application Layer Protocol: DNS | Command and Control |
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration |

These techniques were considered potential mappings based on the observed traffic characteristics rather than confirmed attacker activity.

## Investigation Reports

| Report | Description |
|---|---|
| [Network Protocol Analysis](reports/network-protocol-analysis.md) | Detailed analysis of network protocols, packet headers and Wireshark display filters |
| [DNS Tunneling Investigation](reports/dns-tunneling-investigation.md) | Detailed investigation covering suspicious DNS traffic, payload analysis, entropy, detection and incident response recommendations |
| [Wireshark Display Filter Reference](filters/wireshark-display-filters.md) | Collection of network analysis and DNS tunneling detection filters |

## Repository Structure

```
Wireshark Project/
├── README.md
├── .gitignore
├── diagrams/
│   ├── wireshark-investigation-workflow.drawio
│   └── wireshark-investigation-workflow.png
├── filters/
│   └── wireshark-display-filters.md
├── reports/
│   ├── network-protocol-analysis.md
│   └── dns-tunneling-investigation.md
└── screenshots/
```

The original packet captures are stored locally and excluded from the public repository for privacy and data handling reasons. The relevant findings and packet analysis evidence are included in the investigation reports and screenshots.

## Skills Developed

- Network traffic analysis
- Packet capture and inspection
- Wireshark display filtering
- TCP and UDP analysis
- DNS traffic investigation
- TShark data extraction
- Base32 decoding
- Shannon entropy analysis
- Behaviour-based detection
- False-positive validation
- MITRE ATT&CK mapping
- Security investigation documentation

## Conclusion

Through this project, I gained practical experience in analyzing network traffic and investigating suspicious communication patterns.

The DNS tunneling investigation helped me understand how different network indicators can be combined to identify potentially malicious behaviour instead of relying on a single indicator.

This project also helped me improve my understanding of network security monitoring, threat detection and the investigation process followed by SOC analysts.

## Disclaimer

This project was completed for educational purposes in a lab environment. The suspicious packet capture was used as a training sample, and the findings should not be interpreted as confirmation of a real-world security incident.