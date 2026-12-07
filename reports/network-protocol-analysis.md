# Network Protocol Analysis Using Wireshark

## 1. Project Overview

I started this project to gain practical experience in network traffic analysis using Wireshark and to understand how different network protocols work.

Instead of only studying networking concepts theoretically, I captured live network traffic and examined individual packets to understand their structure and behaviour.

I also practiced using Wireshark display filters to isolate specific network traffic and identify potentially suspicious activity.

## 2. Lab Environment

| Component | Details |
|---|---|
| Operating System | Kali Linux |
| Virtualization | VMware |
| Wireshark Version | 4.6.6 |
| Network Interface | eth0 |
| Analysis Tool | Wireshark |
| Supporting Tools | dumpcap, ping, ip, curl |
| Analysis Type | Live and offline packet analysis |

### 2.1 Wireshark Environment

![Wireshark Environment](../screenshots/01-wireshark-environment.png)

## 3. Network Traffic Capture

Before starting the packet analysis, I checked the available network interfaces and verified network connectivity in my Kali Linux virtual machine.

I selected the eth0 interface in Wireshark and started capturing live network traffic.

I generated network traffic using the ping command and observed how the packets appeared in Wireshark.

### 3.1 Packet Capture Interface

While examining the captured traffic, I became familiar with the three main sections of Wireshark:

- Packet List: Displays the captured packets along with their source, destination, protocol and other information.
- Packet Details: Displays the protocol headers and individual fields of a selected packet.
- Packet Bytes: Displays the raw packet data in hexadecimal and ASCII format.

### 3.2 Live Packet Capture

![Live Packet Capture](../screenshots/02-wireshark-live-packet-capture.png)

This initial capture helped me understand the Wireshark interface before moving on to individual protocol analysis.

## 4. Ethernet Frame Analysis

I started by examining the Ethernet header of a captured packet to understand how devices communicate at the Data Link Layer.

### 4.1 Ethernet Header Fields

| Field | Description |
|---|---|
| Destination MAC Address | Identifies the destination device on the local network |
| Source MAC Address | Identifies the device sending the Ethernet frame |
| EtherType | Identifies the protocol carried inside the Ethernet frame |

By expanding the Ethernet II header in Wireshark, I was able to examine these fields and understand how frames are delivered within a local network.

### 4.2 Practical Evidence

![Ethernet Header Analysis](../screenshots/03-ethernet-header-analysis.png)

## 5. Address Resolution Protocol (ARP) Analysis

After examining the Ethernet header, I analyzed ARP traffic to understand how devices resolve IPv4 addresses to MAC addresses on a local network.

### 5.1 ARP Request and Reply

I examined both ARP request and reply packets in Wireshark.

An ARP request is generally broadcast across the local network to find the MAC address associated with an IPv4 address. The device associated with that address normally responds with its MAC address.

| Field | Description |
|---|---|
| Hardware Type | Identifies the network hardware type |
| Protocol Type | Identifies the network layer protocol |
| Opcode | Identifies an ARP request or reply |
| Sender MAC Address | MAC address of the sending device |
| Sender IP Address | IPv4 address of the sending device |
| Target MAC Address | MAC address of the target device, if known |
| Target IP Address | IPv4 address of the target device |

**ARP Request Analysis**

![ARP Request Header Analysis](../screenshots/15-arp-request-header-analysis.png)

**ARP Reply Analysis**

![ARP Reply Header Analysis](../screenshots/16-arp-reply-header-analysis.png)

### 5.2 ARP Neighbour Table Verification

I checked the neighbour table in Kali Linux to understand how the operating system maintains IP-to-MAC address mappings.

This helped me connect the ARP packets observed in Wireshark with the network information available on the operating system.

![ARP Neighbour Table Verification](../screenshots/17-arp-neighbor-table-verification.png)

### 5.3 ARP Display Filters

I used the following Wireshark display filters to examine ARP traffic separately.

| Display Filter | Purpose |
|---|---|
| `arp` | Display all ARP traffic |
| `arp.opcode == 1` | Display ARP requests |
| `arp.opcode == 2` | Display ARP replies |

### 5.4 ARP Security Analysis

I also explored how ARP traffic could be monitored to identify suspicious IP-to-MAC address mappings.

ARP spoofing can occur when a device sends misleading ARP messages to associate its MAC address with another device's IP address.

From a security perspective, unexpected changes in gateway MAC addresses or conflicting address mappings can be useful investigation indicators.

I practiced filtering gateway-related ARP traffic and checking for potential address conflicts.

**Gateway Conflict Detection**

![ARP Gateway Conflict Detection](../screenshots/22-arp-gateway-conflict-detection.png)

**Conflict Detection Validation**

![ARP Conflict Detection Validation](../screenshots/23-arp-conflict-detection-validation.png)

### 5.5 Additional Evidence

- [ARP Display Filter](../screenshots/14-arp-display-filter.png)
- [ARP Neighbour Reachability](../screenshots/18-arp-neighbor-reachability.png)
- [ARP Request Filter](../screenshots/19-arp-request-filter.png)
- [ARP Reply Filter](../screenshots/20-arp-reply-filter.png)
- [ARP Gateway Filter](../screenshots/21-arp-gateway-filter.png)

This part of the project helped me understand how ARP works and how a SOC analyst could examine ARP traffic for potentially suspicious activity.

## 6. IPv4 Analysis

After analyzing Ethernet and ARP traffic, I examined the IPv4 header to understand how packets are addressed and transmitted between networks.

### 6.1 IPv4 Header Fields

| Field | Description |
|---|---|
| Version | Identifies the IP version being used |
| Header Length | Specifies the size of the IPv4 header |
| Total Length | Specifies the total size of the IP packet |
| Identification | Helps identify fragments belonging to the same packet |
| Flags | Controls packet fragmentation |
| Fragment Offset | Indicates the position of a fragment |
| Time to Live (TTL) | Limits the number of routing hops a packet can pass through |
| Protocol | Identifies the protocol carried inside the IP packet |
| Header Checksum | Helps detect errors in the IPv4 header |
| Source IP Address | Identifies the source of the IP packet |
| Destination IP Address | Identifies the intended destination |

I expanded the IPv4 header in Wireshark and examined these fields to understand the information available at the Network Layer.

### 6.2 Practical Evidence

![IPv4 Header Analysis](../screenshots/04-ipv4-header-analysis.png)

### 6.3 Security Relevance

From a security perspective, examining IPv4 headers can help identify unusual source and destination addresses, unexpected protocols and suspicious fragmentation patterns.

This analysis helped me understand how IP-level information can be useful during network security investigations.

## 7. Internet Control Message Protocol (ICMP) Analysis

I generated ICMP traffic using the ping command and examined the corresponding packets in Wireshark.

The purpose was to understand how ICMP is used to check network connectivity and communicate network-related information.

### 7.1 ICMP Echo Message Fields

| Field | Description |
|---|---|
| Type | Identifies the ICMP message type |
| Code | Provides additional information about the message type |
| Checksum | Helps detect errors in the ICMP message |
| Identifier | Helps associate echo requests with their replies |
| Sequence Number | Helps distinguish individual echo requests and replies |

### 7.2 ICMP Echo Request and Reply

I examined both ICMP echo request and echo reply packets.

| ICMP Message | Type | Code |
|---|---|---|
| Echo Request | 8 | 0 |
| Echo Reply | 0 | 0 |

By comparing the request and reply packets, I understood how ICMP echo messages are used to verify whether a destination is reachable.

**ICMP Header Analysis**

![ICMP Header Analysis](../screenshots/05-icmp-header-analysis.png)

**ICMP Echo Reply Analysis**

![ICMP Echo Reply Analysis](../screenshots/06-icmp-echo-reply-analysis.png)

### 7.3 ICMP Display Filters

I used the following Wireshark display filters to isolate ICMP traffic.

| Display Filter | Purpose |
|---|---|
| `icmp` | Display ICMP traffic |
| `icmp.type == 8` | Display ICMP echo requests |
| `icmp.type == 0` | Display ICMP echo replies |

**ICMP Traffic Filtering**

![ICMP Display Filter](../screenshots/07-icmp-display-filter.png)

### 7.4 Security Relevance

Although ICMP is commonly used for network troubleshooting, it can also be misused for network reconnaissance, flooding and covert communication.

Monitoring unusual ICMP traffic patterns can help a SOC analyst identify activity that requires further investigation.

### 7.5 Additional Evidence

- [ICMP Echo Request Filter](../screenshots/08-icmp-echo-request-filter.png)
- [ICMP Echo Reply Filter](../screenshots/09-icmp-echo-reply-filter.png)

This part of the project helped me understand how ICMP works and how to isolate and examine its traffic using Wireshark.

## 8. TCP and UDP Analysis

After examining the Network Layer protocols, I moved on to TCP and UDP to understand how communication takes place at the Transport Layer.

### 8.1 TCP Traffic Capture

I started a live packet capture on the eth0 interface and generated HTTPS traffic using the following command:

```bash
curl -4 --http1.1 https://example.com
```

I then used the following display filter to identify TCP connection requests directed towards HTTPS servers:

```
tcp.dstport == 443 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

After identifying the SYN packet, I used the Follow TCP Stream feature in Wireshark to isolate the connection.

```
tcp.stream eq 1
```

### 8.2 TCP Three-Way Handshake

I examined the first three packets of the TCP connection to understand how a connection is established between a client and a server.

| Parameter | Observed Value |
|---|---|
| Client IP Address | 192.168.58.131 |
| Server IP Address | 104.20.23.154 |
| Client Port | 48388 |
| Server Port | 443 |
| Requested Domain | example.com |
| TCP Stream Index | 1 |

| Frame Number | TCP Flag | Relative Sequence | Relative Acknowledgement |
|---|---|---|---|
| 20394 | SYN | 0 | Not applicable |
| 20484 | SYN, ACK | 0 | 1 |
| 20485 | ACK | 1 | 1 |

The client first sent a SYN packet to initiate the connection. The server responded with a SYN-ACK packet, and the client completed the handshake by sending an ACK packet.

I also observed TLS 1.3 communication after the handshake, followed by TCP connection termination.

**TCP Three-Way Handshake**

![TCP Three-Way Handshake](../screenshots/tcp-three-way-handshake.png)

### 8.3 TCP Header Analysis

I selected the initial SYN packet and expanded its TCP header to examine the individual fields.

| Header Field | Observed Value |
|---|---|
| Source Port | 48388 |
| Destination Port | 443 |
| Relative Sequence Number | 0 |
| Raw Sequence Number | 76397050 |
| Acknowledgement Number Field | 0 |
| Header Length | 40 bytes |
| Flags | 0x002 (SYN) |
| Window Size | 64240 bytes |
| Checksum | 0x7b08 |
| Urgent Pointer | 0 |
| Options Length | 20 bytes |
| Maximum Segment Size | 1460 bytes |
| TCP Payload Length | 0 bytes |

I also observed TCP options such as Maximum Segment Size, SACK Permitted, Timestamps and Window Scale.

The checksum was marked as unverified by Wireshark. This does not necessarily indicate that the packet was corrupted.

**TCP Header Analysis**

![TCP Header Analysis](../screenshots/tcp-header-analysis.png)

### 8.4 UDP Header Analysis

For UDP analysis, I reused my normal DNS packet capture and applied the following display filter:

```
udp && dns && dns.flags.response == 0
```

I selected frame 10 and expanded the UDP header to examine its structure.

| Header Field | Observed Value |
|---|---|
| Source IP Address | 192.168.58.131 |
| Destination IP Address | 8.8.8.8 |
| Source Port | 59389 |
| Destination Port | 53 |
| UDP Length | 60 bytes |
| UDP Header Length | 8 bytes |
| UDP Payload Length | 52 bytes |
| Checksum | 0x0b89 |
| Checksum Status | Unverified |
| Total Frame Size | 94 bytes |

Unlike TCP, UDP does not require a connection handshake before sending data.

I also verified that the UDP length was equal to the combined size of the UDP header and its payload.

8 bytes (header) + 52 bytes (payload) = 60 bytes

**UDP Header Analysis**

![UDP Header Analysis](../screenshots/udp-header-analysis.png)

### 8.5 TCP and UDP Comparison

| Feature | TCP | UDP |
|---|---|---|
| Connection Type | Connection-oriented | Connectionless |
| Reliability | Provides reliable delivery | No built-in delivery guarantee |
| Minimum Header Size | 20 bytes | 8 bytes |
| Connection Handshake | Required | Not required |
| Ordering | Provides ordered delivery | No built-in ordering guarantee |
| Observed Application | HTTPS | DNS |

### 8.6 Security Relevance

Analyzing TCP and UDP traffic helped me understand how transport layer information can be useful during security investigations.

For example, unusual TCP connection attempts, unexpected destination ports and abnormal UDP traffic patterns can provide useful investigation leads.

This practical exercise also helped me understand the difference between TCP and UDP by examining actual network packets rather than only studying their theoretical differences.

## 9. Wireshark Display Filters

During this project, I practiced using different Wireshark display filters to isolate specific packets instead of manually going through the entire capture.

### 9.1 Protocol-Based Filters

| Display Filter | Purpose |
|---|---|
| `arp` | Display ARP traffic |
| `icmp` | Display ICMP traffic |
| `ip` | Display IPv4 traffic |
| `tcp` | Display TCP traffic |
| `udp` | Display UDP traffic |
| `dns` | Display DNS traffic |
| `tcp.port == 443` | Display TCP traffic using port 443 |
| `ip.addr == 192.168.58.131` | Display IPv4 traffic associated with my Kali Linux VM |

### 9.2 Logical Operators

I also practiced combining multiple conditions using logical operators to make my packet analysis more specific.

| Operator | Symbol | Purpose |
|---|---|---|
| AND | `&&` | Both conditions must be true |
| OR | `\|\|` | At least one condition must be true |
| NOT | `!` | Negates a condition |

Using these operators helped me narrow down the displayed packets and focus on the traffic relevant to my investigation.

**IP Address Filtering**

![IP Address Filter](../screenshots/10-ip-address-filter.png)

**AND Operator Filtering**

![AND Operator Filter](../screenshots/11-and-operator-filter.png)

**OR Operator Filtering**

![OR Operator Filter](../screenshots/12-or-operator-filter.png)

**NOT Operator Filtering**

![NOT Operator Filter](../screenshots/13-not-operator-filter.png)

### 9.3 Security Relevance

Working with display filters helped me understand how a SOC analyst can reduce unnecessary information while investigating network traffic.

Instead of examining thousands of packets individually, I learned how to narrow down traffic based on protocols, IP addresses, port numbers and specific packet characteristics.

I later applied these skills during my DNS tunneling investigation.

## 10. Conclusion and Learning Outcomes

Through this project, I gained practical experience in capturing and analyzing network traffic using Wireshark.

I examined different protocol headers, compared request and response packets, analyzed a TCP three-way handshake and practiced using display filters.

### 10.1 Skills Developed

- Capturing live network traffic.
- Examining Ethernet frames and MAC addresses.
- Understanding ARP requests, replies and neighbour tables.
- Analyzing IPv4 packet headers.
- Examining ICMP echo requests and replies.
- Understanding TCP connection establishment.
- Analyzing TCP and UDP header fields.
- Applying protocol-based and logical display filters.
- Identifying network behaviour that may require further investigation.
- Collecting and documenting practical evidence.

### 10.2 Further Investigation

After completing the basic protocol analysis, I applied these networking concepts to a more detailed DNS tunneling investigation.

In that investigation, I compared normal and suspicious DNS traffic, examined encoded-looking subdomains, calculated Shannon entropy and developed a behaviour-based detection filter.

The complete investigation is documented separately:

[DNS Tunneling Investigation](dns-tunneling-investigation.md)

### 10.3 Final Thoughts

Before working on this project, most of my understanding of network protocols came from studying networking concepts.

Analyzing actual packets helped me understand how these protocols work together and how network traffic can be examined from a security perspective.

This project also helped me build a foundation for network security monitoring and SOC investigations.