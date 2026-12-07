# DNS Tunneling Investigation

## 1. Investigation Overview

In this investigation, I analyzed a suspicious DNS packet capture using Wireshark and TShark to identify possible DNS tunneling and data exfiltration activity.

I first captured normal DNS traffic to understand how DNS queries and responses work. I then compared it with a suspicious packet capture containing unusually long subdomains, repeated TXT queries, sequential identifiers and encoded-looking data.

The purpose of this investigation was to understand how DNS can be misused and how a SOC analyst can detect suspicious communication through network traffic analysis.

## 2. Investigation Objectives

- Understand normal and suspicious DNS behaviour.
- Investigate DNS queries and responses.
- Analyze potentially encoded data within DNS subdomains.
- Perform character frequency and Shannon entropy analysis.
- Identify potential indicators of compromise.
- Develop and validate a behaviour-based detection filter.
- Document findings and recommended incident response actions.

## 3. Lab Environment

| Component | Details |
|---|---|
| Operating System | Kali Linux |
| Virtualization | VMware |
| Wireshark Version | 4.6.6 |
| Analysis Tools | Wireshark and TShark |
| Supporting Tools | Python 3, capinfos, sha256sum |
| Analysis Method | Offline packet capture analysis |
| Normal Capture | 02-normal-dns-capture.pcapng |
| Suspicious Capture | 02-dns-tunneling.pcap |

## 4. Evidence Information

Before analyzing the suspicious packet capture, I calculated its SHA-256 hash using sha256sum and examined its metadata using capinfos. This helped me establish an integrity reference and understand the capture before starting the investigation.

| Property | Value |
|---|---|
| File Name | 02-dns-tunneling.pcap |
| File Format | PCAP |
| Encapsulation | Ethernet |
| Total Packets | 104 |
| File Size | Approximately 20 KB |
| Capture Duration | 131.003110 seconds |
| Timestamp Precision | Microseconds |
| Number of Interfaces | 1 |
| SHA-256 | `bae87cb75d3dbe5fc0418fe6731be5a3be0d48f8a991ce05d1d469c31d31a239` |

The capture contained unusual timestamps dating back to December 1969. Because the actual incident date could not be established, I used relative packet timing for the traffic analysis.
I used a downloaded packet capture for the suspicious DNS traffic investigation. Since I could not independently verify its original source or collection environment, I treated it as a lab sample rather than evidence of a confirmed real-world security incident.

### 4.1 Evidence Verification

I used sha256sum to calculate the hash of the suspicious packet capture and capinfos to examine its metadata.

**SHA-256 Hash Verification**

![SHA-256 Hash Verification](../screenshots/41-dns-tunneling-evidence-sha256.png)

**Packet Capture Metadata**

![Packet Capture Metadata](../screenshots/42-dns-tunneling-capture-metadata.png)

## 5. Normal DNS Traffic Analysis

Before investigating DNS tunneling, I captured normal DNS traffic on the eth0 interface in Kali Linux. I generated a DNS query for example.com using Google's public DNS server (8.8.8.8).

### 5.1 DNS Query and Response

I examined the DNS query and its corresponding response in Wireshark to understand the normal communication process.

| Parameter | Observed Value |
|---|---|
| Client IP Address | 192.168.58.131 |
| DNS Server | 8.8.8.8 |
| Transport Protocol | UDP |
| Destination Port | 53 |
| Queried Domain | example.com |
| Query Type | A (IPv4 Address) |
| Transaction ID | 0xd4af |
| Query Frame | 10 |
| Response Frame | 13 |
| Query Packet Size | 94 bytes |
| Response Packet Size | 561 bytes |
| Response Time | 21.234646 milliseconds |
| Response Code | NOERROR (0) |
| Answer Records | 2 |
| Answer TTL | 300 seconds |

The DNS server returned the following IPv4 addresses:

- 172.66.147.243
- 104.20.23.154

The matching transaction ID helped me correlate the DNS query with its response.

### 5.2 DNS Display Filters

I used the following Wireshark display filters to isolate and examine different aspects of DNS communication.

| Display Filter | Purpose |
|---|---|
| `dns && dns.flags.response == 0` | Identify DNS queries |
| `dns && dns.flags.response == 1` | Identify DNS responses |
| `dns && dns.qry.name == "example.com"` | Filter a specific domain |
| `dns && dns.id == 0xd4af` | Correlate queries and responses |
| `dns && dns.qry.type == 1` | Identify A record queries |
| `dns && dns.flags.response == 1 && dns.flags.rcode == 3` | Identify NXDOMAIN responses |
| `dns && dns.flags.response == 1 && dns.flags.rcode == 0` | Identify successful DNS responses |
| `dns && dns.flags.response == 0 && len(dns.qry.name) > 50` | Identify unusually long query names |

### 5.3 Baseline Findings

The normal capture contained 70 packets, including background network traffic such as multicast DNS (mDNS). After isolating conventional DNS traffic, I identified one DNS query and its corresponding response.

The observed DNS communication had a short domain name, a successful response, two IPv4 address records and a response time of approximately 21 milliseconds.

No conventional DNS queries with domain names longer than 50 characters were observed.

This capture provided a basic reference for comparing normal DNS communication with suspicious DNS tunneling traffic. However, the limited number of conventional DNS queries means that this baseline is not representative of all legitimate DNS behaviour.

### 5.4 Supporting Evidence

The following screenshots show the DNS query, response and baseline analysis that I performed in Wireshark.

**DNS Query Header Analysis**

![DNS Query Header Analysis](../screenshots/26-dns-query-header-analysis.png)

**DNS Response Header Analysis**

![DNS Response Header Analysis](../screenshots/28-dns-response-header-analysis.png)

**DNS Answer Record Analysis**

![DNS Answer Record Analysis](../screenshots/29-dns-answer-record-analysis.png)

**Long DNS Query Baseline Testing**

![Long DNS Query Baseline Testing](../screenshots/40-dns-long-query-baseline-filter.png)

**Additional Evidence**

- [DNS Traffic Capture](../screenshots/24-initial-dns-traffic-capture.png)
- [DNS Lookup Using dig](../screenshots/25-dns-dig-output.png)
- [EDNS Record Analysis](../screenshots/27-dns-edns-record-analysis.png)
- [DNS Authority Record Analysis](../screenshots/30-dns-authority-record-analysis.png)
- [DNS Additional Record Analysis](../screenshots/31-dns-additional-record-analysis.png)
- [EDNS Response Cookie Analysis](../screenshots/32-dns-edns-response-cookie-analysis.png)
- [DNS Transaction ID Filter](../screenshots/36-dns-transaction-id-filter.png)
- [NXDOMAIN Baseline Testing](../screenshots/38-dns-nxdomain-baseline-filter.png)
- [NOERROR Baseline Testing](../screenshots/39-dns-noerror-baseline-filter.png)

## 6. Suspicious DNS Traffic Investigation

After analyzing normal DNS traffic, I opened the suspicious packet capture (02-dns-tunneling.pcap) in Wireshark.

While going through the packets, I noticed repeated DNS TXT queries containing unusually long subdomains. Most of these queries were directed towards the same domain, which made me investigate the traffic further.

### 6.1 Initial Traffic Analysis

I started by identifying the total number of DNS queries and responses in the capture.

| Parameter | Observed Value |
|---|---|
| Total Packets | 104 |
| DNS Queries | 52 |
| DNS Responses | 52 |
| Suspicious DNS Queries | 48 |
| Suspicious DNS Responses | 48 |
| Other DNS Queries | 4 |
| Source IP Address | 10.0.5.23 |
| DNS Responder | 10.0.5.1 |
| Destination Port | 53 |
| Transport Protocol | UDP |
| Suspicious Domain | datasync-cdn.net |
| Suspicious Query Type | TXT (16) |

Out of 52 DNS queries, 48 were associated with datasync-cdn.net, accounting for approximately 92.3% of all DNS queries in the capture.

### 6.2 Identifying Suspicious DNS Queries

I used the following Wireshark display filter to isolate queries associated with the suspicious domain:

```wireshark
dns && dns.flags.response == 0 && dns.qry.name contains "datasync-cdn.net"
```

The filter displayed 48 DNS queries. I noticed that all these queries had similar characteristics, including their packet size, query type and domain name structure.

| Characteristic | Observed Value |
|---|---|
| Query Packet Size | 143 bytes |
| Response Packet Size | 241 bytes |
| Full Query Name Length | 83 characters |
| First Subdomain Label Length | 58 characters |
| Query Type | TXT |
| Number of DNS Labels | 5 |

### 6.3 Suspicious Domain Name Structure

While examining the DNS queries, I noticed that the subdomains followed a consistent structure.

```text
<encoded-looking-data>.<sequence-id>.up.datasync-cdn.net
```

The first label contained a long string of characters that appeared to be encoded data. The second label contained a hexadecimal identifier that increased sequentially from 0000 to 002f.

The consistent structure and sequential identifiers made me suspect that the DNS queries were being used to transfer data in smaller chunks.

### 6.4 DNS Response Analysis

I also examined the responses associated with these suspicious queries.

| Parameter | Observed Value |
|---|---|
| Response Type | TXT |
| TXT Response Content | ok |
| TTL | 1 second |
| Response Code | NOERROR (0) |
| Total Matching Responses | 48 |

All 48 suspicious DNS responses contained the TXT value "ok" and had a TTL of one second.

The repeated response content appeared to behave like an acknowledgement rather than a typical DNS lookup response.

### 6.5 Initial Findings

Based on my initial analysis, I identified several characteristics that could indicate DNS tunneling:

- Unusually long DNS subdomains.
- Repeated TXT record queries.
- Consistent query and response packet sizes.
- Sequential hexadecimal identifiers.
- Repeated acknowledgement-like responses.
- Very low DNS response TTL.
- A large proportion of DNS traffic associated with a single domain.

These observations suggested possible DNS tunneling activity. However, further analysis was required to understand the encoded-looking data and determine whether the traffic was being used to transfer information.

### 6.6 Supporting Evidence

The following screenshots show how I identified and examined the suspicious DNS traffic in Wireshark.

**Initial Suspicious Traffic Analysis**

![Initial Suspicious Traffic Analysis](../screenshots/43-dns-tunneling-initial-analysis.png)

**Suspicious Domain Filtering**

![Suspicious Domain Filtering](../screenshots/45-dns-tunneling-suspicious-domain-filtered.png)

**Suspicious DNS Query Packet Analysis**

![Suspicious DNS Query Packet Analysis](../screenshots/47-dns-tunneling-query-packet-analysis.png)

**Suspicious DNS Response Packet Analysis**

![Suspicious DNS Response Packet Analysis](../screenshots/48-dns-tunneling-response-packet-analysis.png)

**Additional Evidence**

- [DNS Queries Filtered](../screenshots/44-dns-tunneling-queries-filtered.png)
- [TXT Queries Filtered](../screenshots/46-dns-tunneling-txt-queries-filtered.png)
- [Long DNS Query Detection](../screenshots/dns-tunneling-long-query-detection.png)
- [DNS Query Count Analysis](../screenshots/dns-tunneling-query-count-analysis.png)
- [TXT Response Analysis](../screenshots/dns-tunneling-txt-response-analysis.png)
- [TTL Consistency Analysis](../screenshots/dns-tunneling-ttl-consistency-analysis.png)

## 7. Encoded Payload and Entropy Analysis

After identifying the suspicious DNS queries, I wanted to understand what the long subdomains contained and whether they were being used to carry encoded data.

### 7.1 Extracting Suspicious DNS Queries

I used TShark to extract the suspicious DNS query names from the packet capture for further analysis.

I separated the first subdomain label from each query and examined its length and character distribution.

| Parameter | Observed Value |
|---|---|
| Extracted Suspicious Queries | 48 |
| Characters per First Label | 58 |
| Total Extracted Characters | 2784 |
| Unique Characters | 32 |
| Character Set | a-z and 2-7 |
| Possible Encoding | Base32 |

All 48 extracted labels had the same length and used characters consistent with the Base32 alphabet.

### 7.2 Base32 Decoding

To check whether the subdomains contained Base32-encoded data, I selected one of the extracted labels and converted it to uppercase.

After adding the required padding, I decoded it using the Base32 utility in Kali Linux and examined the output using xxd.

The decoding produced 36 bytes of binary data instead of readable text.

This showed that the selected label could be decoded as Base32 data. However, I could not determine whether the original data was encrypted, compressed or another form of binary content.

### 7.3 Shannon Entropy Analysis

I used Python to calculate the Shannon entropy of the extracted characters.

Entropy measures the randomness or uncertainty of data. I wanted to check whether the character distribution was different from what is normally expected in readable domain names.

| Parameter | Result |
|---|---|
| Total Characters Analyzed | 2784 |
| Unique Characters | 32 |
| Maximum Possible Entropy | 5 bits per character |
| Calculated Shannon Entropy | 4.9904 bits per character |

The calculated entropy was very close to the maximum possible entropy for a 32-character alphabet.

This indicated that the characters were distributed almost uniformly across the available alphabet.

### 7.4 Sequence Identifier Analysis

I also examined the second label of each suspicious DNS query.

The identifiers followed a hexadecimal sequence starting from 0000 and ending at 002f.

I verified that all 48 sequence identifiers were consecutive, with no missing identifiers.

This pattern suggested that the data might have been divided into smaller chunks and transmitted in a specific order.

### 7.5 Analysis Findings

The Base32-compatible character set, high entropy, consistent label length and sequential identifiers strengthened my suspicion that the DNS queries were being used as a data transfer channel.

However, high entropy alone does not prove malicious activity or encryption. I was also unable to identify the original content of the decoded data.

Based on the combined findings, I considered this traffic consistent with possible DNS tunneling, but I could not confirm actual data theft from the packet capture alone.

### 7.6 Supporting Evidence

The following screenshots show how I examined the suspicious subdomains, decoded a sample label and analyzed the character distribution using Python.

**Base32 Alphabet Verification**

![Base32 Alphabet Verification](../screenshots/dns-tunneling-base32-alphabet-verification.png)

**Base32 Payload Decoding**

![Base32 Payload Decoding](../screenshots/dns-tunneling-base32-payload-decoding.png)

**Shannon Entropy Analysis**

![Shannon Entropy Analysis](../screenshots/dns-tunneling-payload-entropy-analysis.png)

**Complete Sequence Verification**

![Complete Sequence Verification](../screenshots/dns-tunneling-complete-sequence-verification.png)

**Additional Evidence**

- [Subdomain Length Analysis](../screenshots/dns-tunneling-subdomain-length-analysis.png)
- [Payload Character Analysis](../screenshots/dns-tunneling-payload-character-analysis.png)
- [Hexadecimal Sequence Analysis](../screenshots/dns-tunneling-hexadecimal-sequence.png)
- [Final Sequence Analysis](../screenshots/dns-tunneling-final-sequence.png)

## 8. Traffic Timing and Behaviour Analysis

After analyzing the encoded data, I wanted to understand how frequently the suspicious DNS queries were being transmitted.

### 8.1 Wireshark I/O Graph Analysis

I opened the I/O Graph from the Statistics menu in Wireshark and applied the following display filter:

```
dns && dns.flags.response == 0 && dns.qry.name contains "datasync-cdn.net"
```

I configured the graph using the following settings:

| Setting | Value |
|---|---|
| Graph Name | Suspicious DNS Queries |
| Time Interval | 1 second |
| Graph Style | Bar |
| Y-Axis | Packets |

This helped me visualize the suspicious DNS queries throughout the capture.

### 8.2 Traffic Timing Observations

| Parameter | Observed Value |
|---|---|
| Total Capture Duration | 131.003110 seconds |
| Suspicious DNS Queries | 48 |
| First Suspicious Query | 0 seconds |
| Last Suspicious Query | 130.983110 seconds |
| Observed Query Intervals | Approximately 2–4 seconds |
| Average Query Rate | Approximately 22 queries per minute |

From the graph, I observed that the suspicious queries were transmitted repeatedly throughout the capture rather than occurring in a single burst.

The queries appeared at relatively regular intervals, although the time between them was not always the same.

### 8.3 Behaviour Analysis

I noticed that the repeated communication pattern was accompanied by several other characteristics:

- Consistent DNS query and response sizes.
- Sequential hexadecimal identifiers.
- Repeated TXT queries to the same domain.
- Identical acknowledgement-like responses.
- Continuous communication throughout the capture.

When I compared these observations with the earlier payload analysis, the traffic appeared consistent with an automated data transfer mechanism.

The timing pattern alone was not enough to confirm DNS tunneling, but it provided additional evidence when combined with the other suspicious characteristics.

### 8.4 Supporting Evidence

I used the Wireshark I/O Graph to visualize how frequently the suspicious DNS queries were transmitted throughout the capture.

**Suspicious DNS Query Frequency**

![Suspicious DNS Query Frequency](../screenshots/dns-tunneling-query-frequency.png)

The graph shows repeated DNS queries throughout the capture, which helped me identify the recurring communication pattern.

## 9. Indicators of Compromise (IOCs)

Based on my investigation, I identified several network indicators and behavioural patterns associated with the suspected DNS tunneling activity.

### 9.1 Network Indicators

| Indicator Type | Value | Description |
|---|---|---|
| Domain Name | `datasync-cdn.net` | Domain associated with suspicious DNS queries |
| Source IP Address | `10.0.5.23` | Host generating suspicious DNS queries |
| DNS Responder | `10.0.5.1` | System responding to DNS queries |
| Destination Port | 53/UDP | Port used for DNS communication |
| DNS Record Type | TXT (16) | Record type used in suspicious queries |

### 9.2 Behavioural Indicators

| Indicator | Observed Behaviour |
|---|---|
| Long DNS Query Names | 83 characters |
| Encoded-Looking Subdomains | 58-character labels |
| Character Set | Base32-compatible alphabet |
| High Shannon Entropy | 4.9904 bits per character |
| Sequential Identifiers | 0000 to 002f |
| Repeated DNS Responses | TXT value "ok" |
| Low DNS TTL | 1 second |
| Query Frequency | Approximately 22 queries per minute |
| Consistent Packet Sizes | 143-byte queries and 241-byte responses |

### 9.3 Indicator Assessment

During the investigation, I found that the combination of these indicators was more useful than looking at any single indicator separately.

For example, TXT records and long domain names can also appear in legitimate DNS traffic. However, when combined with high entropy, sequential identifiers and repeated acknowledgement-like responses, the activity becomes more suspicious.

I would use these indicators to investigate similar traffic in a SOC environment and correlate the findings with DNS logs, firewall logs and endpoint activity.

Since this investigation was performed using a lab packet capture, these indicators should be treated as investigation leads rather than confirmed malicious indicators. The source IP and DNS responder are not necessarily compromised or malicious systems.

## 10. Detection and Validation

After completing the traffic analysis, I wanted to create a detection filter that could identify similar suspicious DNS queries without depending on a specific domain name.

### 10.1 Behaviour-Based Detection

Based on my findings, I selected three characteristics for the detection filter:

- The packet must be a DNS query.
- The DNS record type must be TXT.
- The DNS query name must be longer than 50 characters.

I combined these conditions into the following Wireshark display filter:

```
dns && dns.flags.response == 0 && dns.qry.type == 16 && len(dns.qry.name) > 50
```

I chose this approach because a suspicious domain name could change, while similar tunneling behaviour might still be present in the network traffic.

### 10.2 Detection Filter Testing

I applied the filter to the suspicious packet capture to check whether it could identify the queries investigated earlier.

| Parameter | Result |
|---|---|
| Total Packets | 104 |
| Total DNS Queries | 52 |
| Expected Suspicious Queries | 48 |
| Detected Suspicious Queries | 48 |
| Missed Suspicious Queries | 0 |
| Other DNS Queries Matched | 0 |

The filter successfully identified all 48 suspicious queries without matching the four other DNS queries in the capture.

### 10.3 False-Positive Validation

To check whether the filter would also flag normal DNS traffic, I applied the same filter to my normal DNS packet capture.

| Parameter | Result |
|---|---|
| Capture File | 02-normal-dns-capture.pcapng |
| Total Packets | 70 |
| Conventional DNS Queries | 1 |
| Matching Packets | 0 |
| Observed False Positives | 0 |

No packets matched the detection filter in the normal capture.

This showed that the filter could distinguish the suspicious queries from the normal DNS traffic available in my lab.

### 10.4 Detection Limitations

Although the filter worked successfully in both captures, I identified some limitations:

- Legitimate DNS TXT queries can also contain long domain names.
- DNS tunneling can use record types other than TXT.
- Shorter encoded subdomains could bypass the length condition.
- The filter does not directly measure entropy or analyze query frequency.
- The normal DNS capture was too small to evaluate real-world false-positive rates.

Because of these limitations, I would use this filter as an initial investigation method rather than a standalone detection rule in a production SOC environment.

For better detection, I would combine query length, entropy, request frequency and domain reputation with endpoint and DNS logs.

### 10.5 Supporting Evidence

I tested the same behaviour-based detection filter against both the suspicious and normal DNS captures to compare the results.

**Behaviour-Based Detection**

![Behaviour-Based Detection](../screenshots/dns-tunneling-behavioral-detection.png)

The filter identified all 48 suspicious DNS queries in the suspicious packet capture.

**False-Positive Validation**

![False-Positive Validation](../screenshots/dns-tunneling-false-positive-validation.png)

When I applied the same filter to the normal DNS capture, no packets matched. This helped me validate the filter within my lab environment.

## 11. MITRE ATT&CK Mapping

After completing the investigation, I mapped the observed DNS behaviour to relevant MITRE ATT&CK techniques to understand how similar activity could be used by an attacker.

### 11.1 Relevant Techniques

| Technique ID | Technique Name | Tactic |
|---|---|---|
| T1071.004 | Application Layer Protocol: DNS | Command and Control |
| T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration |

### 11.2 Application Layer Protocol: DNS (T1071.004)

Attackers can misuse DNS to communicate with compromised systems while making the communication appear similar to normal network traffic.

During my investigation, I observed repeated DNS TXT queries containing encoded-looking subdomains, sequential identifiers and acknowledgement-like responses.

These characteristics are consistent with the possible use of DNS as a communication channel. However, I could not confirm the presence of an actual command-and-control server.

### 11.3 Exfiltration Over Unencrypted Non-C2 Protocol (T1048.003)

DNS can also be misused to transfer data outside a network by placing encoded information inside DNS query names.

The suspicious capture contained long Base32-compatible subdomains with sequential identifiers. This suggested that information might have been divided into smaller chunks for transmission.

I considered this technique as a possible mapping if the traffic was being used for exfiltration over a separate, unencrypted DNS channel. However, the purpose and original content of the transmitted data could not be confirmed.

### 11.4 Mapping Assessment

Mapping the observed behaviour to MITRE ATT&CK helped me understand how DNS tunneling could relate to different stages of an attack.

These mappings are based on the characteristics observed during my investigation and should not be treated as confirmation of an actual attack.

### 11.5 References

- MITRE ATT&CK T1071.004: https://attack.mitre.org/techniques/T1071/004/
- MITRE ATT&CK T1048.003: https://attack.mitre.org/techniques/T1048/003/

## 12. Conclusion and Recommendations

### 12.1 Investigation Conclusion

In this investigation, I analyzed normal and suspicious DNS traffic using Wireshark, TShark and Python to understand how DNS can be misused for data transfer.

Out of 52 DNS queries in the suspicious capture, I identified 48 queries associated with datasync-cdn.net.

The suspicious traffic contained long Base32-compatible subdomains, sequential hexadecimal identifiers, high entropy and repeated TXT responses with a TTL of one second.

I also analyzed the timing of the queries and observed repeated communication throughout the capture.

Based on these findings, I concluded that the observed traffic was consistent with suspected DNS tunneling activity. However, I could not confirm actual data exfiltration or identify the original content of the transmitted data.

I also developed a behaviour-based detection filter that successfully identified all 48 suspicious queries without matching the normal DNS queries available in my lab captures.

### 12.2 Recommended Incident Response Actions

If I encountered similar DNS activity in a real SOC environment, I would take the following steps:

- Investigate the source host generating the suspicious DNS queries.
- Review DNS, firewall and endpoint logs for additional evidence.
- Check the suspicious domain using threat intelligence sources.
- Identify the process responsible for generating the DNS requests.
- Preserve relevant packet captures and logs for further investigation.
- Consider blocking the domain and isolating the affected host if the threat is confirmed.
- Monitor other systems for similar DNS communication patterns.

### 12.3 Detection and Prevention Recommendations

To improve detection and reduce the risk of DNS tunneling, I would recommend:

- Monitoring DNS query length, frequency and entropy.
- Monitoring unusual DNS record types and repeated requests.
- Restricting direct external DNS communication to approved DNS resolvers.
- Centralizing DNS logs in a SIEM for monitoring and correlation.
- Combining network monitoring with endpoint detection and response tools.
- Regularly reviewing and tuning detection rules to reduce false positives.

### 12.4 Investigation Limitations

This investigation was limited to the available packet captures. I did not have access to endpoint logs, process information or the original data being transmitted.

The normal DNS capture also contained a limited number of conventional DNS queries, so the detection filter would require further testing before being used in a production environment.

### 12.5 What I Learned

Through this project, I gained practical experience in:

- Analyzing network traffic using Wireshark.
- Understanding normal and suspicious DNS communication.
- Extracting packet information using TShark.
- Investigating encoded data and calculating Shannon entropy.
- Identifying potential indicators of compromise.
- Creating and testing behaviour-based detection filters.
- Mapping suspicious activity to MITRE ATT&CK.
- Documenting a network security investigation.

This project helped me understand how a SOC analyst can investigate suspicious network traffic by combining packet analysis, behavioural observations and detection techniques rather than relying on a single indicator.