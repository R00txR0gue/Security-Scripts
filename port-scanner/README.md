# Python TCP Port Scanner

A TCP connect scanner built with Python's standard library, to understand what tools
like Nmap do underneath. Use it only on systems you are authorised to test.

## Features
- Target and port range from the command line
- Threaded scanning
- Service name lookup by port number (a guess, not version detection)
- Banner grabbing for services that speak first
- JSON output

## Usage
```bash
python3 scanner.py 192.168.1.9
python3 scanner.py 192.168.1.9 -p 1-1024 -t 100 -o results.json
```

## How it works
Each thread opens a socket and calls `connect_ex()`, which returns 0 when the TCP
handshake succeeds. Open ports are then read once for a banner.

## Example run
Kali Linux (192.168.1.8) scanning Metasploitable 2 (192.168.1.9) in a home lab.
The earlier lab report used a host only network (192.168.56.x); the addresses
differ because the VM network settings changed between sessions.

![Scanner results](screenshot1.png)

12 open ports were found on ports 1 to 1024: 21, 22, 23, 25, 53, 80, 111, 139, 445,
512, 513 and 514.

### Reading the results
- The banner is the real evidence. Port 21 returned `220 (vsFTPd 2.3.4)`, port 22
  returned an OpenSSH banner, and port 25 returned a Postfix banner.
- The service name comes from a lookup table of usual port numbers, so it can be
  wrong. In this run ports 22 and 23 were labelled `ftp`, but the banner on port 22
  shows SSH. Trust the banner over the name.
- Port 23 returned unreadable bytes. This looks like Telnet negotiation data.
- Ports such as 80, 53 and 111 show no banner because those services wait for the
  client to send data first.

## Limitations
TCP and IPv4 only. A full connection is made, so the scan is easy to log. Filtered
and closed ports are not told apart. Banners are read once, with no probes sent, so
silent services show nothing.
