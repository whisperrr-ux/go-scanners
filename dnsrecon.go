// dnsrecon.go - DNS reconnaissance and enumeration tool
// Author: ByteCreeper (bytecreeper@proton.me)
// Usage: go run dnsrecon.go -domain <domain> [-type <record>] [-json]

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
)

type DNSResult struct {
	Domain  string            `json:"domain"`
	Records map[string][]string `json:"records"`
	Errors  []string          `json:"errors,omitempty"`
}

func lookupA(domain string) ([]string, error) {
	ips, err := net.LookupIP(domain)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ip := range ips {
		if ipv4 := ip.To4(); ipv4 != nil {
			results = append(results, ipv4.String())
		}
	}
	return results, nil
}

func lookupAAAA(domain string) ([]string, error) {
	ips, err := net.LookupIP(domain)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ip := range ips {
		if ip.To4() == nil {
			results = append(results, ip.String())
		}
	}
	return results, nil
}

func lookupMX(domain string) ([]string, error) {
	mxs, err := net.LookupMX(domain)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, mx := range mxs {
		results = append(results, fmt.Sprintf("%s (priority: %d)", mx.Host, mx.Pref))
	}
	return results, nil
}

func lookupNS(domain string) ([]string, error) {
	nss, err := net.LookupNS(domain)
	if err != nil {
		return nil, err
	}
	var results []string
	for _, ns := range nss {
		results = append(results, ns.Host)
	}
	return results, nil
}

func lookupTXT(domain string) ([]string, error) {
	return net.LookupTXT(domain)
}

func lookupCNAME(domain string) ([]string, error) {
	cname, err := net.LookupCNAME(domain)
	if err != nil {
		return nil, err
	}
	return []string{cname}, nil
}

func lookupReverse(ip string) ([]string, error) {
	names, err := net.LookupAddr(ip)
	if err != nil {
		return nil, err
	}
	return names, nil
}

func main() {
	domain := flag.String("domain", "", "Domain to query")
	recordType := flag.String("type", "all", "Record type: A, AAAA, MX, NS, TXT, CNAME, PTR, or all")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	flag.Parse()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "Error: -domain is required")
		flag.Usage()
		os.Exit(1)
	}

	result := DNSResult{
		Domain:  *domain,
		Records: make(map[string][]string),
	}

	recordType_ := strings.ToUpper(*recordType)
	
	lookups := map[string]func(string) ([]string, error){
		"A":     lookupA,
		"AAAA":  lookupAAAA,
		"MX":    lookupMX,
		"NS":    lookupNS,
		"TXT":   lookupTXT,
		"CNAME": lookupCNAME,
		"PTR":   lookupReverse,
	}

	var typesToQuery []string
	if recordType_ == "ALL" {
		typesToQuery = []string{"A", "AAAA", "MX", "NS", "TXT", "CNAME"}
	} else {
		typesToQuery = []string{recordType_}
	}

	if !*jsonOutput {
		fmt.Printf("DNS Reconnaissance: %s\n", *domain)
		fmt.Println(strings.Repeat("=", 50))
	}

	for _, rtype := range typesToQuery {
		fn, ok := lookups[rtype]
		if !ok {
			result.Errors = append(result.Errors, fmt.Sprintf("Unknown record type: %s", rtype))
			continue
		}

		records, err := fn(*domain)
		if err != nil {
			if !*jsonOutput {
				fmt.Printf("\n[%s] No records or error\n", rtype)
			}
			continue
		}

		if len(records) > 0 {
			result.Records[rtype] = records
			if !*jsonOutput {
				fmt.Printf("\n[%s Records]\n", rtype)
				for _, r := range records {
					fmt.Printf("  %s\n", r)
				}
			}
		}
	}

	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
	} else {
		fmt.Printf("\n%s\n", strings.Repeat("=", 50))
		fmt.Printf("Found records for %d type(s)\n", len(result.Records))
	}
}
