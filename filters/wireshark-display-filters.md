# Wireshark Display Filter Reference

## Overview

During this project, I used different Wireshark display filters to isolate network traffic, examine protocol behaviour and investigate suspicious DNS communication.

I created this reference to keep useful filters in one place for future network security investigations.

## 1. Basic Protocol Filters

| Display Filter | Purpose |
|---|---|
| `eth` | Display Ethernet traffic |
| `arp` | Display ARP traffic |
| `ip` | Display IPv4 traffic |
| `icmp` | Display ICMP traffic |
| `tcp` | Display TCP traffic |
| `udp` | Display UDP traffic |
| `dns` | Display DNS traffic |
| `tls` | Display TLS traffic |

## 2. IP Address and Logical Filters

| Display Filter | Purpose |
|---|---|
| `ip.addr == 192.168.58.131` | Display traffic associated with my Kali Linux VM |
| `ip.src == 192.168.58.131` | Display traffic originating from the VM |
| `ip.dst == 192.168.58.131` | Display traffic destined for the VM |
| `ip.addr == 192.168.58.131 && tcp` | Display TCP traffic associated with the VM |
| `tcp or udp` | Display either TCP or UDP traffic |
| `!arp` | Exclude ARP traffic |

## 3. ARP Analysis Filters

| Display Filter | Purpose |
|---|---|
| `arp` | Display all ARP packets |
| `arp.opcode == 1` | Display ARP requests |
| `arp.opcode == 2` | Display ARP replies |
| `arp.duplicate-address-detected` | Display packets flagged for duplicate address detection |

ARP filters can help investigate unexpected IP-to-MAC address mappings and possible gateway conflicts.

An unexpected mapping does not necessarily confirm ARP spoofing. Additional verification is required.

## 4. ICMP Analysis Filters

| Display Filter | Purpose |
|---|---|
| `icmp` | Display ICMP packets |
| `icmp.type == 8` | Display ICMP echo requests |
| `icmp.type == 0` | Display ICMP echo replies |
| `icmp.type == 3` | Display destination unreachable messages |

## 5. TCP and UDP Analysis Filters

| Display Filter | Purpose |
|---|---|
| `tcp.port == 443` | Display TCP traffic using port 443 |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Display initial SYN packets |
| `tcp.flags.syn == 1 && tcp.flags.ack == 1` | Display SYN-ACK packets |
| `tcp.flags.fin == 1` | Display packets with the FIN flag |
| `tcp.flags.reset == 1` | Display TCP reset packets |
| `tcp.stream eq 1` | Isolate TCP stream 1 |
| `tcp.analysis.retransmission` | Display detected TCP retransmissions |
| `udp.port == 53` | Display UDP traffic using port 53 |

### HTTPS Connection Analysis

I used the following filter to identify the initial TCP connection request during my HTTPS traffic capture:

```
tcp.dstport == 443 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

I then isolated the connection using:

```
tcp.stream eq 1
```

The stream index depends on the capture being analyzed and may change when packets are exported into a separate capture file.

## 6. DNS Analysis Filters

| Display Filter | Purpose |
|---|---|
| `dns` | Display DNS traffic |
| `dns.flags.response == 0` | Display DNS queries |
| `dns.flags.response == 1` | Display DNS responses |
| `dns.qry.name == "example.com"` | Display DNS traffic associated with example.com |
| `dns.qry.type == 1` | Display DNS packets containing A-type questions |
| `dns.qry.type == 16` | Display DNS packets containing TXT-type questions |
| `dns.id == 0xd4af` | Display packets matching the observed DNS transaction ID |
| `dns.flags.response == 1 && dns.flags.rcode == 0` | Display successful DNS responses |
| `dns.flags.response == 1 && dns.flags.rcode == 3` | Display NXDOMAIN responses |
| `dns && len(dns.qry.name) > 50` | Display DNS packets containing long query names |

## 7. DNS Tunneling Investigation Filters

### 7.1 Suspicious Domain Filtering

```
dns.qry.name contains "datasync-cdn.net"
```

I used domain-based filtering to isolate traffic associated with the suspicious domain observed during my investigation.

### 7.2 Suspicious TXT Queries

```
dns && dns.flags.response == 0 && dns.qry.type == 16
```

This filter isolates DNS queries requesting TXT records.

### 7.3 Long DNS Queries

```
dns && dns.flags.response == 0 && len(dns.qry.name) > 50
```

Long DNS query names can be useful investigation indicators, especially when combined with unusual character patterns and repeated queries.

### 7.4 Behaviour-Based Detection Filter

```
dns && dns.flags.response == 0 && dns.qry.type == 16 && len(dns.qry.name) > 50
```

I developed this filter based on the traffic characteristics observed during my DNS tunneling investigation.

Unlike domain-based filtering, this approach does not depend on a specific suspicious domain name.

## 8. Detection Validation

| Validation Metric | Result |
|---|---|
| Expected Suspicious Queries | 48 |
| Detected Suspicious Queries | 48 |
| Missed Suspicious Queries | 0 |
| Other Queries in Suspicious Capture | 4 |
| Other Queries Matched | 0 |
| Conventional Queries in Normal Capture | 1 |
| Matches in Normal Capture | 0 |

**Detection Evidence**

![Behaviour-Based Detection](../screenshots/dns-tunneling-behavioral-detection.png)

**False-Positive Validation**

![False-Positive Validation](../screenshots/dns-tunneling-false-positive-validation.png)

## 9. Detection Limitations

The behaviour-based filter successfully identified the suspicious queries within my lab captures. However, it has several limitations:

- Legitimate DNS TXT queries may also contain long domain names.
- DNS tunneling can use record types other than TXT.
- Shorter encoded subdomains may not match the filter.
- Encrypted DNS traffic may prevent direct inspection of query names.
- The filter does not independently confirm malicious activity or data exfiltration.
- Validation was limited to the packet captures used in this project.

Additional analysis of query frequency, entropy, domain reputation and endpoint activity would be required during a real security investigation.

## 10. Related Investigation Reports

- [Network Protocol Analysis](../reports/network-protocol-analysis.md)
- [DNS Tunneling Investigation](../reports/dns-tunneling-investigation.md)

## Conclusion

Creating this filter reference helped me organize the Wireshark filters used throughout my project and understand how different filtering techniques can support network security investigations.