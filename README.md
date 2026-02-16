# go-scanners

Fast, concurrent security scanning tools written in Go. Zero external dependencies - just compile and run.

## Tools

| Tool | Description |
|------|-------------|
| `portscan.go` | Fast concurrent TCP port scanner with service detection |
| `dnsrecon.go` | DNS reconnaissance and record enumeration |
| `httpprobe.go` | HTTP/HTTPS endpoint prober with security header analysis |
| `subbrute.go` | Subdomain bruteforce enumeration |
| `hashcrack.go` | Simple hash cracker with wordlist support |
| `cidrgen.go` | CIDR range expansion and IP list generator |

## Building

Compile any tool:

```bash
go build -o portscan portscan.go
go build -o dnsrecon dnsrecon.go
# ... etc
```

Or run directly:

```bash
go run portscan.go -target example.com
```

Build all tools:

```bash
for f in *.go; do go build -o "${f%.go}" "$f"; done
```

## Usage Examples

### Port Scanner

```bash
# Scan common ports
go run portscan.go -target 192.168.1.1

# Scan specific range with more threads
go run portscan.go -target example.com -ports 1-65535 -threads 500

# Custom ports, JSON output
go run portscan.go -target 10.0.0.1 -ports 22,80,443,3389 -json
```

### DNS Reconnaissance

```bash
# Get all record types
go run dnsrecon.go -domain example.com

# Specific record type
go run dnsrecon.go -domain example.com -type MX

# JSON output
go run dnsrecon.go -domain example.com -json
```

### HTTP Prober

```bash
# Probe single URL
go run httpprobe.go -url https://example.com

# Include all response headers
go run httpprobe.go -url example.com -headers

# Probe multiple URLs from stdin
cat urls.txt | go run httpprobe.go -stdin -json

# Follow redirects
go run httpprobe.go -url example.com -follow
```

### Subdomain Bruteforce

```bash
# Use built-in wordlist
go run subbrute.go -domain example.com

# Custom wordlist
go run subbrute.go -domain example.com -wordlist /path/to/subdomains.txt

# More threads
go run subbrute.go -domain example.com -threads 100 -json
```

### Hash Cracker

```bash
# Auto-detect hash type, use built-in wordlist
go run hashcrack.go -hash 5f4dcc3b5aa765d61d8327deb882cf99

# Specify type and custom wordlist
go run hashcrack.go -hash <hash> -type sha256 -wordlist rockyou.txt
```

### CIDR Generator

```bash
# Show CIDR info
go run cidrgen.go -cidr 192.168.1.0/24

# List all IPs
go run cidrgen.go -cidr 10.0.0.0/28 -list

# Expand IP range
go run cidrgen.go -range 192.168.1.1-192.168.1.50
```

## Output Format

All tools support `-json` flag for structured JSON output, suitable for piping to other tools or parsing.

## Cross-Compilation

Build for different platforms:

```bash
# Linux
GOOS=linux GOARCH=amd64 go build -o portscan-linux portscan.go

# Windows
GOOS=windows GOARCH=amd64 go build -o portscan.exe portscan.go

# macOS
GOOS=darwin GOARCH=amd64 go build -o portscan-mac portscan.go
```

## Author

ByteCreeper (bytecreeper@proton.me)

## Disclaimer

These tools are for authorized security testing and educational purposes only. Obtain proper authorization before scanning systems you do not own.
