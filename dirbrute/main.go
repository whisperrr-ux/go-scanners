// dirbrute - Web directory brute-forcer
// Author: ByteCreeper

package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Result struct {
	Path       string
	StatusCode int
	Size       int64
}

func checkPath(client *http.Client, baseURL, path string) *Result {
	url := strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(path, "/")
	
	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	
	// Skip common "not found" codes
	if resp.StatusCode == 404 || resp.StatusCode == 400 {
		return nil
	}
	
	return &Result{
		Path:       path,
		StatusCode: resp.StatusCode,
		Size:       resp.ContentLength,
	}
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

func main() {
	url := flag.String("url", "", "Target URL")
	wordlist := flag.String("wordlist", "", "Path to wordlist")
	workers := flag.Int("workers", 20, "Number of concurrent workers")
	timeout := flag.Int("timeout", 10, "Request timeout in seconds")
	extensions := flag.String("ext", "", "Extensions to append (e.g., php,html,txt)")
	followRedirects := flag.Bool("follow", false, "Follow redirects")
	insecure := flag.Bool("insecure", false, "Skip TLS verification")
	
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s -url <target> -wordlist <file> [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s -url https://example.com -wordlist common.txt\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -url http://target -wordlist dirs.txt -ext php,html -workers 50\n", os.Args[0])
	}
	
	flag.Parse()
	
	if *url == "" || *wordlist == "" {
		flag.Usage()
		os.Exit(1)
	}
	
	words, err := loadWordlist(*wordlist)
	if err != nil {
		fmt.Printf("Error loading wordlist: %v\n", err)
		os.Exit(1)
	}
	
	// Parse extensions
	var exts []string
	if *extensions != "" {
		for _, ext := range strings.Split(*extensions, ",") {
			ext = strings.TrimSpace(ext)
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			exts = append(exts, ext)
		}
	}
	
	// Expand wordlist with extensions
	var paths []string
	for _, word := range words {
		paths = append(paths, word)
		for _, ext := range exts {
			paths = append(paths, word+ext)
		}
	}
	
	// HTTP client
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure},
		MaxIdleConns:    *workers,
	}
	
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(*timeout) * time.Second,
	}
	
	if !*followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	
	fmt.Printf("[*] Target: %s\n", *url)
	fmt.Printf("[*] Wordlist: %d entries\n", len(paths))
	fmt.Printf("[*] Workers: %d\n", *workers)
	fmt.Println("========================================")
	
	startTime := time.Now()
	
	// Worker pool
	var wg sync.WaitGroup
	pathChan := make(chan string, len(paths))
	resultChan := make(chan *Result, len(paths))
	
	// Start workers
	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range pathChan {
				if result := checkPath(client, *url, path); result != nil {
					resultChan <- result
				}
			}
		}()
	}
	
	// Send paths
	go func() {
		for _, path := range paths {
			pathChan <- path
		}
		close(pathChan)
	}()
	
	// Collect results
	go func() {
		wg.Wait()
		close(resultChan)
	}()
	
	var results []*Result
	for result := range resultChan {
		results = append(results, result)
		statusColor := ""
		switch {
		case result.StatusCode >= 200 && result.StatusCode < 300:
			statusColor = "\033[32m" // Green
		case result.StatusCode >= 300 && result.StatusCode < 400:
			statusColor = "\033[33m" // Yellow
		case result.StatusCode >= 400 && result.StatusCode < 500:
			statusColor = "\033[31m" // Red
		}
		fmt.Printf("%s[%d]\033[0m /%s (size: %d)\n", statusColor, result.StatusCode, result.Path, result.Size)
	}
	
	duration := time.Since(startTime)
	
	fmt.Println("\n========================================")
	fmt.Printf("[*] Scan complete in %v\n", duration.Round(time.Millisecond))
	fmt.Printf("[*] Found %d paths\n", len(results))
}
