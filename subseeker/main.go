// subseeker - Subdomain enumeration tool
// Author: ByteCreeper

package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type Subdomain struct {
	Name   string   `json:"name"`
	IPs    []string `json:"ips,omitempty"`
	Source string   `json:"source"`
}

func queryCrtSh(domain string) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", domain)
	
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	
	var results []struct {
		NameValue string `json:"name_value"`
	}
	
	if err := json.Unmarshal(body, &results); err != nil {
		return nil, err
	}
	
	seen := make(map[string]bool)
	var subdomains []string
	
	for _, r := range results {
		names := strings.Split(r.NameValue, "\n")
		for _, name := range names {
			name = strings.ToLower(strings.TrimSpace(name))
			if strings.HasSuffix(name, domain) && !strings.Contains(name, "*") {
				if !seen[name] {
					seen[name] = true
					subdomains = append(subdomains, name)
				}
			}
		}
	}
	
	return subdomains, nil
}

func queryHackerTarget(domain string) ([]string, error) {
	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain)
	
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	
	if strings.Contains(string(body), "error") {
		return nil, fmt.Errorf("API error")
	}
	
	var subdomains []string
	lines := strings.Split(string(body), "\n")
	for _, line := range lines {
		parts := strings.Split(line, ",")
		if len(parts) >= 1 {
			sub := strings.TrimSpace(parts[0])
			if strings.HasSuffix(sub, domain) {
				subdomains = append(subdomains, sub)
			}
		}
	}
	
	return subdomains, nil
}

func bruteForce(domain string, wordlist string, workers int) ([]string, error) {
	file, err := os.Open(wordlist)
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
	
	var wg sync.WaitGroup
	var mu sync.Mutex
	var found []string
	
	wordChan := make(chan string, len(words))
	
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for word := range wordChan {
				subdomain := word + "." + domain
				_, err := net.LookupHost(subdomain)
				if err == nil {
					mu.Lock()
					found = append(found, subdomain)
					mu.Unlock()
				}
			}
		}()
	}
	
	for _, word := range words {
		wordChan <- word
	}
	close(wordChan)
	
	wg.Wait()
	return found, nil
}

func resolveSubdomain(subdomain string) []string {
	ips, err := net.LookupHost(subdomain)
	if err != nil {
		return nil
	}
	return ips
}

func main() {
	domain := flag.String("domain", "", "Target domain")
	wordlist := flag.String("wordlist", "", "Wordlist for brute-force")
	workers := flag.Int("workers", 20, "Number of workers for brute-force")
	resolve := flag.Bool("resolve", false, "Resolve IPs for subdomains")
	jsonOutput := flag.Bool("json", false, "Output as JSON")
	output := flag.String("output", "", "Output file")
	
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s -domain <target> [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s -domain example.com\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -domain example.com -wordlist subs.txt -resolve\n", os.Args[0])
	}
	
	flag.Parse()
	
	if *domain == "" {
		flag.Usage()
		os.Exit(1)
	}
	
	fmt.Printf("[*] Enumerating subdomains for: %s\n", *domain)
	fmt.Println("========================================")
	
	allSubs := make(map[string]string)
	
	// Query crt.sh
	fmt.Print("[*] Querying crt.sh... ")
	if subs, err := queryCrtSh(*domain); err == nil {
		fmt.Printf("%d found\n", len(subs))
		for _, sub := range subs {
			allSubs[sub] = "crt.sh"
		}
	} else {
		fmt.Println("error")
	}
	
	// Query HackerTarget
	fmt.Print("[*] Querying HackerTarget... ")
	if subs, err := queryHackerTarget(*domain); err == nil {
		fmt.Printf("%d found\n", len(subs))
		for _, sub := range subs {
			if _, exists := allSubs[sub]; !exists {
				allSubs[sub] = "hackertarget"
			}
		}
	} else {
		fmt.Println("error")
	}
	
	// Brute force if wordlist provided
	if *wordlist != "" {
		fmt.Printf("[*] Brute-forcing with wordlist... ")
		if subs, err := bruteForce(*domain, *wordlist, *workers); err == nil {
			fmt.Printf("%d found\n", len(subs))
			for _, sub := range subs {
				if _, exists := allSubs[sub]; !exists {
					allSubs[sub] = "bruteforce"
				}
			}
		} else {
			fmt.Printf("error: %v\n", err)
		}
	}
	
	// Build results
	var results []Subdomain
	for sub, source := range allSubs {
		sd := Subdomain{Name: sub, Source: source}
		if *resolve {
			sd.IPs = resolveSubdomain(sub)
		}
		results = append(results, sd)
	}
	
	// Sort results
	sort.Slice(results, func(i, j int) bool {
		return results[i].Name < results[j].Name
	})
	
	fmt.Println("\n========================================")
	fmt.Printf("[*] Total unique subdomains: %d\n\n", len(results))
	
	// Output
	var outputData string
	if *jsonOutput {
		data, _ := json.MarshalIndent(results, "", "  ")
		outputData = string(data)
	} else {
		var lines []string
		for _, r := range results {
			line := r.Name
			if len(r.IPs) > 0 {
				line += " -> " + strings.Join(r.IPs, ", ")
			}
			lines = append(lines, line)
		}
		outputData = strings.Join(lines, "\n")
	}
	
	if *output != "" {
		os.WriteFile(*output, []byte(outputData), 0644)
		fmt.Printf("[+] Results saved to: %s\n", *output)
	} else {
		fmt.Println(outputData)
	}
}
