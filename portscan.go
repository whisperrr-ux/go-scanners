// portscan.go - Fast concurrent TCP port scanner
// Author: ByteCreeper (bytecreeper@proton.me)
// Usage: go run portscan.go -target <host> [-ports <range>] [-threads <n>] [-timeout <ms>] [-json]

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ScanResult struct {
	Target     string       `json:"target"`
	OpenPorts  []PortInfo   `json:"open_ports"`
	ScanTime   string       `json:"scan_time"`
	TotalPorts int          `json:"total_ports_scanned"`
}

type PortInfo struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	State   string `json:"state"`
}

var commonPorts = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
	143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgres",
	5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt", 27017: "mongodb",
}

func parsePortRange(portRange string) ([]int, error) {
	var ports []int
	
	for _, part := range strings.Split(portRange, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid range: %s", part)
			}
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || start > end || start < 1 || end > 65535 {
				return nil, fmt.Errorf("invalid range: %s", part)
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			ports = append(ports, p)
		}
	}
	return ports, nil
}

func scanPort(target string, port int, timeout time.Duration) *PortInfo {
	address := fmt.Sprintf("%s:%d", target, port)
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return nil
	}
	conn.Close()
	
	service := "unknown"
	if s, ok := commonPorts[port]; ok {
		service = s
	}
	
	return &PortInfo{
		Port:    port,
		Service: service,
		State:   "open",
	}
}

func main() {
	target := flag.String("target", "", "Target host to scan")
	portRange := flag.String("ports", "1-1024", "Port range (e.g., 1-1024, 80,443, 22-25,80,443)")
	threads := flag.Int("threads", 100, "Number of concurrent threads")
	timeoutMs := flag.Int("timeout", 1000, "Connection timeout in milliseconds")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "Error: -target is required")
		flag.Usage()
		os.Exit(1)
	}

	ports, err := parsePortRange(*portRange)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing ports: %v\n", err)
		os.Exit(1)
	}

	timeout := time.Duration(*timeoutMs) * time.Millisecond
	startTime := time.Now()

	var openPorts []PortInfo
	var mu sync.Mutex
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, *threads)

	if !*jsonOutput {
		fmt.Printf("Scanning %s (%d ports)...\n\n", *target, len(ports))
	}

	for _, port := range ports {
		wg.Add(1)
		semaphore <- struct{}{}
		
		go func(p int) {
			defer wg.Done()
			defer func() { <-semaphore }()
			
			if result := scanPort(*target, p, timeout); result != nil {
				mu.Lock()
				openPorts = append(openPorts, *result)
				if !*jsonOutput {
					fmt.Printf("  %d/tcp open  %s\n", result.Port, result.Service)
				}
				mu.Unlock()
			}
		}(port)
	}

	wg.Wait()
	elapsed := time.Since(startTime)

	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Port < openPorts[j].Port
	})

	if *jsonOutput {
		result := ScanResult{
			Target:     *target,
			OpenPorts:  openPorts,
			ScanTime:   elapsed.String(),
			TotalPorts: len(ports),
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
	} else {
		fmt.Printf("\nScan complete: %d open ports found in %s\n", len(openPorts), elapsed)
	}
}
