// httpprobe.go - HTTP/HTTPS endpoint prober with header analysis
// Author: ByteCreeper (bytecreeper@proton.me)
// Usage: go run httpprobe.go -url <url> [-follow] [-headers] [-json]
//        cat urls.txt | go run httpprobe.go -stdin [-json]

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type ProbeResult struct {
	URL            string            `json:"url"`
	Status         int               `json:"status"`
	StatusText     string            `json:"status_text"`
	ContentLength  int64             `json:"content_length"`
	ContentType    string            `json:"content_type"`
	Server         string            `json:"server,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	SecurityHeaders SecurityAnalysis `json:"security_headers,omitempty"`
	RedirectURL    string            `json:"redirect_url,omitempty"`
	ResponseTime   string            `json:"response_time"`
	Error          string            `json:"error,omitempty"`
}

type SecurityAnalysis struct {
	XFrameOptions       string `json:"x_frame_options,omitempty"`
	XContentTypeOptions string `json:"x_content_type_options,omitempty"`
	XSSProtection       string `json:"x_xss_protection,omitempty"`
	StrictTransport     string `json:"strict_transport_security,omitempty"`
	ContentSecurityPolicy string `json:"content_security_policy,omitempty"`
	MissingHeaders      []string `json:"missing_security_headers,omitempty"`
}

func probeURL(url string, followRedirects bool, includeHeaders bool, timeout time.Duration) ProbeResult {
	result := ProbeResult{URL: url}
	
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		url = "https://" + url
		result.URL = url
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	
	if !followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	start := time.Now()
	resp, err := client.Get(url)
	elapsed := time.Since(start)
	result.ResponseTime = elapsed.String()

	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	result.Status = resp.StatusCode
	result.StatusText = resp.Status
	result.ContentLength = resp.ContentLength
	result.ContentType = resp.Header.Get("Content-Type")
	result.Server = resp.Header.Get("Server")

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		result.RedirectURL = resp.Header.Get("Location")
	}

	// Security header analysis
	secHeaders := SecurityAnalysis{}
	secHeaders.XFrameOptions = resp.Header.Get("X-Frame-Options")
	secHeaders.XContentTypeOptions = resp.Header.Get("X-Content-Type-Options")
	secHeaders.XSSProtection = resp.Header.Get("X-XSS-Protection")
	secHeaders.StrictTransport = resp.Header.Get("Strict-Transport-Security")
	secHeaders.ContentSecurityPolicy = resp.Header.Get("Content-Security-Policy")

	// Check for missing security headers
	if secHeaders.XFrameOptions == "" {
		secHeaders.MissingHeaders = append(secHeaders.MissingHeaders, "X-Frame-Options")
	}
	if secHeaders.XContentTypeOptions == "" {
		secHeaders.MissingHeaders = append(secHeaders.MissingHeaders, "X-Content-Type-Options")
	}
	if secHeaders.StrictTransport == "" && strings.HasPrefix(url, "https") {
		secHeaders.MissingHeaders = append(secHeaders.MissingHeaders, "Strict-Transport-Security")
	}
	if secHeaders.ContentSecurityPolicy == "" {
		secHeaders.MissingHeaders = append(secHeaders.MissingHeaders, "Content-Security-Policy")
	}
	result.SecurityHeaders = secHeaders

	if includeHeaders {
		result.Headers = make(map[string]string)
		for key, values := range resp.Header {
			result.Headers[key] = strings.Join(values, ", ")
		}
	}

	return result
}

func main() {
	url := flag.String("url", "", "URL to probe")
	stdin := flag.Bool("stdin", false, "Read URLs from stdin")
	follow := flag.Bool("follow", false, "Follow redirects")
	headers := flag.Bool("headers", false, "Include all response headers")
	timeoutSec := flag.Int("timeout", 10, "Request timeout in seconds")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	flag.Parse()

	timeout := time.Duration(*timeoutSec) * time.Second
	var results []ProbeResult

	if *stdin {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line != "" {
				result := probeURL(line, *follow, *headers, timeout)
				results = append(results, result)
				if !*jsonOutput {
					printResult(result)
				}
			}
		}
	} else if *url != "" {
		result := probeURL(*url, *follow, *headers, timeout)
		results = append(results, result)
		if !*jsonOutput {
			printResult(result)
		}
	} else {
		fmt.Fprintln(os.Stderr, "Error: -url or -stdin required")
		flag.Usage()
		os.Exit(1)
	}

	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(results) == 1 {
			enc.Encode(results[0])
		} else {
			enc.Encode(results)
		}
	}
}

func printResult(r ProbeResult) {
	if r.Error != "" {
		fmt.Printf("[ERROR] %s - %s\n", r.URL, r.Error)
		return
	}
	
	fmt.Printf("[%d] %s", r.Status, r.URL)
	if r.Server != "" {
		fmt.Printf(" (Server: %s)", r.Server)
	}
	fmt.Printf(" [%s]\n", r.ResponseTime)
	
	if len(r.SecurityHeaders.MissingHeaders) > 0 {
		fmt.Printf("      Missing security headers: %s\n", strings.Join(r.SecurityHeaders.MissingHeaders, ", "))
	}
	if r.RedirectURL != "" {
		fmt.Printf("      Redirects to: %s\n", r.RedirectURL)
	}
}
