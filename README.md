# Go Security Scanners

Fast, compiled security tools written in Go.

## Tools

| Tool | Description |
|------|-------------|
| `portscan` | Fast concurrent TCP port scanner |
| `dirbrute` | Web directory brute-forcer |
| `subseeker` | Subdomain enumeration tool |

## Building

```bash
# Build all tools
cd portscan && go build -o ../bin/portscan
cd ../dirbrute && go build -o ../bin/dirbrute
cd ../subseeker && go build -o ../bin/subseeker

# Or build with optimizations
go build -ldflags="-s -w" -o portscan
```

## Usage

### Port Scanner
```bash
./portscan -host 192.168.1.1 -common
./portscan -host example.com -ports 1-1000
./portscan -host 10.0.0.1 -ports 22,80,443,8080 -workers 50 -timeout 500
```

### Directory Brute-forcer
```bash
./dirbrute -url https://example.com -wordlist common.txt
./dirbrute -url http://target -wordlist dirs.txt -ext php,html -workers 50
./dirbrute -url https://target -wordlist list.txt -insecure -follow
```

### Subdomain Seeker
```bash
./subseeker -domain example.com
./subseeker -domain example.com -wordlist subs.txt -resolve
./subseeker -domain example.com -json -output subs.json
```

## Features

- **Fast**: Concurrent scanning with configurable workers
- **Portable**: Single binary, no dependencies
- **Cross-platform**: Builds for Windows, Linux, macOS

## Cross-compilation

```bash
# Linux
GOOS=linux GOARCH=amd64 go build -o portscan-linux

# Windows
GOOS=windows GOARCH=amd64 go build -o portscan.exe

# macOS
GOOS=darwin GOARCH=amd64 go build -o portscan-mac
```

## Notes

- Default timeout is 1 second for port scanning
- Directory brute-forcer respects robots.txt (manual check recommended)
- Subdomain enumeration uses crt.sh and HackerTarget APIs
