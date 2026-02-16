// portscan - Fast concurrent TCP port scanner
// Author: ByteCreeper

package main

import (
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

var commonPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
	1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
}

var serviceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
	3306: "mysql", 3389: "rdp", 5432: "postgres", 6379: "redis",
	8080: "http-proxy", 27017: "mongodb",
}

type ScanResult struct {
	Port    int
	Open    bool
	Service string
}

func scanPort(host string, port int, timeout time.Duration) ScanResult {
	result := ScanResult{Port: port, Open: false}
	
	address := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", address, timeout)
	
	if err == nil {
		result.Open = true
		result.Service = serviceNames[port]
		if result.Service == "" {
			result.Service = "unknown"
		}
		conn.Close()
	}
	
	return result
}

func parsePorts(portSpec string) []int {
	var ports []int
	
	parts := strings.Split(portSpec, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) == 2 {
				start, _ := strconv.Atoi(rangeParts[0])
				end, _ := strconv.Atoi(rangeParts[1])
				for p := start; p <= end; p++ {
					ports = append(ports, p)
				}
			}
		} else {
			p, _ := strconv.Atoi(part)
			if p > 0 {
				ports = append(ports, p)
			}
		}
	}
	
	return ports
}

func main() {
	host := flag.String("host", "", "Target host")
	portSpec := flag.String("ports", "", "Port specification (e.g., 22,80,443 or 1-1000)")
	common := flag.Bool("common", false, "Scan common ports only")
	timeout := flag.Int("timeout", 1000, "Timeout in milliseconds")
	workers := flag.Int("workers", 100, "Number of concurrent workers")
	
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s -host <target> [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s -host 192.168.1.1 -common\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -host example.com -ports 1-1000\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -host 10.0.0.1 -ports 22,80,443,8080 -workers 50\n", os.Args[0])
	}
	
	flag.Parse()
	
	if *host == "" {
		flag.Usage()
		os.Exit(1)
	}
	
	var ports []int
	if *common {
		ports = commonPorts
	} else if *portSpec != "" {
		ports = parsePorts(*portSpec)
	} else {
		ports = commonPorts
	}
	
	if len(ports) == 0 {
		fmt.Println("Error: No ports specified")
		os.Exit(1)
	}
	
	timeoutDuration := time.Duration(*timeout) * time.Millisecond
	
	fmt.Printf("[*] Scanning %s\n", *host)
	fmt.Printf("[*] Ports: %d, Workers: %d, Timeout: %dms\n", len(ports), *workers, *timeout)
	fmt.Println("========================================")
	
	startTime := time.Now()
	
	// Worker pool
	var wg sync.WaitGroup
	portChan := make(chan int, len(ports))
	resultChan := make(chan ScanResult, len(ports))
	
	// Start workers
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range portChan {
				result := scanPort(*host, port, timeoutDuration)
				resultChan <- result
			}
		}()
	}
	
	// Send ports to workers
	go func() {
		for _, port := range ports {
			portChan <- port
		}
		close(portChan)
	}()
	
	// Wait for completion
	go func() {
		wg.Wait()
		close(resultChan)
	}()
	
	// Collect results
	var openPorts []ScanResult
	for result := range resultChan {
		if result.Open {
			openPorts = append(openPorts, result)
		}
	}
	
	duration := time.Since(startTime)
	
	// Sort by port number
	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Port < openPorts[j].Port
	})
	
	// Display results
	fmt.Println("\nOpen ports:")
	for _, result := range openPorts {
		fmt.Printf("  %d/tcp open (%s)\n", result.Port, result.Service)
	}
	
	fmt.Println("\n========================================")
	fmt.Printf("[*] Scan complete in %v\n", duration.Round(time.Millisecond))
	fmt.Printf("[*] %d open port(s) found\n", len(openPorts))
}
