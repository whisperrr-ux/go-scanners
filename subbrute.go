// subbrute.go - Subdomain bruteforce enumeration tool
// Author: ByteCreeper (bytecreeper@proton.me)
// Usage: go run subbrute.go -domain <domain> [-wordlist <file>] [-threads <n>] [-json]

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type SubdomainResult struct {
	Domain        string   `json:"domain"`
	Subdomains    []Subdomain `json:"subdomains"`
	Total         int      `json:"total_found"`
	WordlistSize  int      `json:"wordlist_size"`
	ScanTime      string   `json:"scan_time"`
}

type Subdomain struct {
	Name string   `json:"name"`
	IPs  []string `json:"ips"`
}

var defaultWordlist = []string{
	"www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
	"dns", "dns1", "dns2", "mx", "mx1", "mx2", "blog", "dev", "staging", "test",
	"api", "app", "admin", "administrator", "secure", "vpn", "remote", "portal",
	"support", "help", "docs", "status", "beta", "demo", "shop", "store", "cdn",
	"static", "assets", "img", "images", "media", "video", "download", "downloads",
	"backup", "old", "new", "m", "mobile", "wap", "forum", "forums", "wiki",
	"git", "svn", "hg", "jenkins", "ci", "build", "deploy", "stage", "uat",
	"qa", "prod", "production", "internal", "intranet", "extranet", "partner",
	"client", "customer", "auth", "login", "sso", "oauth", "ldap", "ad",
	"exchange", "owa", "autodiscover", "cpanel", "whm", "webmin", "plesk",
	"mysql", "db", "database", "sql", "postgres", "mongo", "redis", "elastic",
	"kibana", "grafana", "prometheus", "nagios", "zabbix", "monitor", "logs",
	"syslog", "splunk", "elk", "aws", "azure", "cloud", "gcp", "s3", "storage",
}

func loadWordlist(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var words []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		word := strings.TrimSpace(scanner.Text())
		if word != "" && !strings.HasPrefix(word, "#") {
			words = append(words, word)
		}
	}
	return words, scanner.Err()
}

func checkSubdomain(subdomain string) *Subdomain {
	ips, err := net.LookupIP(subdomain)
	if err != nil {
		return nil
	}
	
	var ipList []string
	for _, ip := range ips {
		ipList = append(ipList, ip.String())
	}
	
	if len(ipList) > 0 {
		return &Subdomain{Name: subdomain, IPs: ipList}
	}
	return nil
}

func main() {
	domain := flag.String("domain", "", "Target domain")
	wordlist := flag.String("wordlist", "", "Path to wordlist file (optional)")
	threads := flag.Int("threads", 50, "Number of concurrent threads")
	timeoutSec := flag.Int("timeout", 2, "DNS lookup timeout in seconds")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	flag.Parse()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "Error: -domain is required")
		flag.Usage()
		os.Exit(1)
	}

	// Set DNS timeout
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Duration(*timeoutSec) * time.Second}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	var words []string
	if *wordlist != "" {
		var err error
		words, err = loadWordlist(*wordlist)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading wordlist: %v\n", err)
			os.Exit(1)
		}
	} else {
		words = defaultWordlist
	}

	if !*jsonOutput {
		fmt.Printf("Bruteforcing subdomains for: %s\n", *domain)
		fmt.Printf("Wordlist size: %d | Threads: %d\n\n", len(words), *threads)
	}

	startTime := time.Now()
	var found []Subdomain
	var mu sync.Mutex
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, *threads)

	for _, word := range words {
		wg.Add(1)
		semaphore <- struct{}{}
		
		go func(w string) {
			defer wg.Done()
			defer func() { <-semaphore }()
			
			subdomain := fmt.Sprintf("%s.%s", w, *domain)
			if result := checkSubdomain(subdomain); result != nil {
				mu.Lock()
				found = append(found, *result)
				if !*jsonOutput {
					fmt.Printf("[+] %s -> %s\n", result.Name, strings.Join(result.IPs, ", "))
				}
				mu.Unlock()
			}
		}(word)
	}

	wg.Wait()
	elapsed := time.Since(startTime)

	if *jsonOutput {
		result := SubdomainResult{
			Domain:       *domain,
			Subdomains:   found,
			Total:        len(found),
			WordlistSize: len(words),
			ScanTime:     elapsed.String(),
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
	} else {
		fmt.Printf("\nScan complete: %d subdomains found in %s\n", len(found), elapsed)
	}
}
