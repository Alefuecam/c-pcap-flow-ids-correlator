# PCAP Flow Analyzer \& IDS Alert Correlator

A C tool that parses network traffic from PCAP files with libpcap, groups packets
into bidirectional flows, and correlates them with Suricata IDS alerts to give
security investigations more context.

## Features

* Parses Ethernet, IPv4, TCP and UDP headers with bounds checking on every layer
* Aggregates packets into flows (5-tuple) using a hash table with chaining
* Tracks packets, bytes and duration per flow
* Loads Suricata `eve.json` alerts (json-c)
* Correlates alerts with flows by 5-tuple and timestamp window

## Architecture

|File|Responsibility|
|-|-|
|`main.c`|Entry point: reads the PCAP, builds flows, runs correlation|
|`parser.c/h`|Ethernet -> IPv4 -> TCP/UDP header parsing into `packet\\\_info`|
|`flow.c/h`|Bidirectional flow hash table (insert, lookup, print, free)|
|`alert.c/h`|Parses Suricata `eve.json` alerts into a dynamic array|
|`correlate.c/h`|Links each alert to its flow (5-tuple + time window)|

## Requirements

Linux, gcc, make, `libpcap-dev`, `libjson-c-dev`, Suricata (to generate alerts).

## Build

&#x20;   make



## Usage

&#x20;   ./analyzer <file.pcap> \[eve.json]



Generate alerts for a capture with Suricata in offline mode:

&#x20;   suricata -r test.pcap -S /var/lib/suricata/rules/suricata.rules -k none -l suricata-out
./analyzer test.pcap suricata-out/eve.json



## Test environment

* Ubuntu VM in VirtualBox (NAT network); captures made with tcpdump
* Suricata 8 run offline on PCAP files, with ET Open plus custom local rules (`rules/local.rules`)
* Checksum offloading disabled (`ethtool -K enp0s3 tx off rx off`) so captures have valid checksums
* Memory checked with valgrind: no leaks

## Sample output

&#x20;   Examlpe 1
rm -f analyzer main.o parser.o flow.o alert.o

gcc -std=gnu11 -Wall -Wextra -g -c main.c
gcc -std=gnu11 -Wall -Wextra -g -c parser.c
gcc -std=gnu11 -Wall -Wextra -g -c flow.c
gcc -std=gnu11 -Wall -Wextra -g -c alert.c
gcc -std=gnu11 -Wall -Wextra -g -o analyzer main.o parser.o flow.o alert.o -lpcap -ljson-c
SOURCE                    DESTINATION            PROTO PACKETS     BYTES  DURATION
10.0.2.15:34909       <-> 91.189.91.111:123      UDP         2       460    0.111s
10.0.2.15:35388       <-> 185.125.190.123:123    UDP         2       460    0.145s
10.0.2.15:34038       <-> 100.65.69.62:53        UDP         2       196    0.018s
10.0.2.15:57153       <-> 185.125.190.122:123    UDP         2       460    0.142s
10.0.2.15:33439       <-> 100.65.69.62:53        UDP         2       408    0.018s
10.0.2.15:0           <-> 8.8.8.8:0              ICMP       10       980    4.029s
10.0.2.15:60836       <-> 185.125.190.100:80     TCP        11       804    0.286s
10.0.2.15:35660       <-> 91.189.91.112:123      UDP         2       460    0.112s
10.0.2.15:38312       <-> 104.20.23.154:80       TCP        11      1714    0.125s
10.0.2.15:33701       <-> 91.189.91.113:123      UDP         2       460    0.126s
10.0.2.15:41304       <-> 172.66.147.243:80      TCP        11      1646    0.126s

Total flows: 11

18:04:58.113511  10.0.2.15:0 -> 8.8.8.8:0  ICMP  sid=1000001  LOCAL ICMP echo request
18:05:20.727082  10.0.2.15:38312 -> 104.20.23.154:80  TCP   sid=2024364  ET SCAN Possible Nmap User-Agent Observed
18:05:20.727082  10.0.2.15:38312 -> 104.20.23.154:80  TCP   sid=1000003  LOCAL HTTP request to example.com
18:04:59.114922  10.0.2.15:0 -> 8.8.8.8:0  ICMP  sid=1000001  LOCAL ICMP echo request
18:05:00.120527  10.0.2.15:0 -> 8.8.8.8:0  ICMP  sid=1000001  LOCAL ICMP echo request
18:05:01.123990  10.0.2.15:0 -> 8.8.8.8:0  ICMP  sid=1000001  LOCAL ICMP echo request
18:05:02.125511  10.0.2.15:0 -> 8.8.8.8:0  ICMP  sid=1000001  LOCAL ICMP echo request
18:05:08.871146  10.0.2.15:34038 -> 100.65.69.62:53  UDP   sid=1000002  LOCAL DNS query for example.com
18:05:08.975448  10.0.2.15:41304 -> 172.66.147.243:80  TCP   sid=1000003  LOCAL HTTP request to example.com

Total alerts: 9

&#x20;   Example 2
SOURCE                    DESTINATION            PROTO PACKETS     BYTES  DURATION

10.0.2.15:51480       <-> 45.33.32.156:80        TCP        10      1242    2.541s
10.0.2.15:36312       <-> 45.33.32.156:80        TCP        27      8669    8.537s
10.0.2.15:51494       <-> 45.33.32.156:80        TCP        10      1663    2.542s
10.0.2.15:36300       <-> 45.33.32.156:80        TCP         4       242    0.104s
10.0.2.15:51508       <-> 45.33.32.156:80        TCP        10      1204    1.511s
10.0.2.15:33494       <-> 45.33.32.156:22        TCP         9       568    0.304s
10.0.2.15:42612       <-> 45.33.32.156:443       TCP         2       134    2.500s
10.0.2.15:51524       <-> 45.33.32.156:80        TCP        14      3749    1.285s
10.0.2.15:51512       <-> 45.33.32.156:80        TCP        10      1214    1.459s
10.0.2.15:59582       <-> 91.189.91.111:123      UDP         2       460    0.084s
10.0.2.15:33490       <-> 45.33.32.156:22        TCP         4       242    0.105s
10.0.2.15:36284       <-> 45.33.32.156:80        TCP         4       242    0.099s
10.0.2.15:51514       <-> 45.33.32.156:80        TCP        14      3726    1.527s
10.0.2.15:51492       <-> 45.33.32.156:80        TCP        27      8669    2.542s

Total flows: 14

=== Flows with IDS alerts ===

10.0.2.15:51480       <-> 45.33.32.156:80        TCP        10      1242    2.541s
18:39:21.429374  sid=2024364  ET SCAN Possible Nmap User-Agent Observed

10.0.2.15:51494       <-> 45.33.32.156:80        TCP        10      1663    2.542s
18:39:21.427952  sid=2024364  ET SCAN Possible Nmap User-Agent Observed

10.0.2.15:51508       <-> 45.33.32.156:80        TCP        10      1204    1.511s
18:39:22.929360  sid=2024364  ET SCAN Possible Nmap User-Agent Observed

10.0.2.15:51512       <-> 45.33.32.156:80        TCP        10      1214    1.459s
18:39:22.941172  sid=2024364  ET SCAN Possible Nmap User-Agent Observed

Matched 4 of 4 alerts to 4 flows



## Design notes

* **Bidirectional flows:** a symmetric XOR hash puts A->B and B->A in the same bucket.
* **Time window:** an alert matches a flow only if its timestamp falls within
the observed flow lifetime, with a tolerance of ±1 second. This reduces
the likelihood of associating temporally unrelated alerts with a flow.
* **Memory:** flows are heap-allocated and freed on exit; alerts are stored in a
doubling array; alerts are linked to flows by pointer, without copying.

## Limitations

\- IPv4 only (IPv6 is skipped).

\- Ethernet link type only.

\- Offline PCAP analysis only.

\- Packets sharing the same bidirectional 5-tuple are aggregated into a

&#x20; single flow throughout the capture, without session expiration.

\- IPv4 fragment reassembly is not implemented.

\- VLAN-tagged Ethernet frames are not currently supported.

\- Flow timestamp tracking assumes chronological packet ordering.



\## Sample data and privacy



The project was developed and tested in a personal Ubuntu virtual

machine using controlled network traffic.



Raw packet captures and IDS logs are excluded from the public

repository to prevent the unintended disclosure of network

identifiers, packet payloads, or other sensitive information.



Users can reproduce the testing workflow using their own PCAP

files and Suricata-generated alerts.

