// cidrgen.go - CIDR range expansion and IP list generator
// Author: ByteCreeper (bytecreeper@proton.me)
// Usage: go run cidrgen.go -cidr <range> [-json]
//        go run cidrgen.go -range <start>-<end> [-json]

package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
)

type CIDRResult struct {
	Input      string   `json:"input"`
	Network    string   `json:"network"`
	Broadcast  string   `json:"broadcast"`
	FirstHost  string   `json:"first_host"`
	LastHost   string   `json:"last_host"`
	TotalHosts int      `json:"total_hosts"`
	Netmask    string   `json:"netmask"`
	IPs        []string `json:"ips,omitempty"`
}

func ipToUint32(ip net.IP) uint32 {
	ip = ip.To4()
	return binary.BigEndian.Uint32(ip)
}

func uint32ToIP(n uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, n)
	return ip
}

func expandCIDR(cidr string, includeIPs bool) (*CIDRResult, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	mask := ipnet.Mask
	ones, bits := mask.Size()
	
	network := ipnet.IP.To4()
	networkInt := ipToUint32(network)
	
	// Calculate broadcast
	hostBits := uint32(bits - ones)
	broadcastInt := networkInt | ((1 << hostBits) - 1)
	broadcast := uint32ToIP(broadcastInt)
	
	// Calculate host range
	firstHost := uint32ToIP(networkInt + 1)
	lastHost := uint32ToIP(broadcastInt - 1)
	totalHosts := int(broadcastInt - networkInt - 1)
	
	if totalHosts < 0 {
		totalHosts = 0
	}

	result := &CIDRResult{
		Input:      cidr,
		Network:    network.String(),
		Broadcast:  broadcast.String(),
		FirstHost:  firstHost.String(),
		LastHost:   lastHost.String(),
		TotalHosts: totalHosts,
		Netmask:    net.IP(mask).String(),
	}

	if includeIPs && totalHosts > 0 && totalHosts <= 65536 {
		for i := networkInt + 1; i < broadcastInt; i++ {
			result.IPs = append(result.IPs, uint32ToIP(i).String())
		}
	}

	return result, nil
}

func expandRange(rangeStr string) ([]string, error) {
	parts := strings.Split(rangeStr, "-")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid range format, use: start-end")
	}

	startIP := net.ParseIP(strings.TrimSpace(parts[0]))
	endIP := net.ParseIP(strings.TrimSpace(parts[1]))
	
	if startIP == nil || endIP == nil {
		return nil, fmt.Errorf("invalid IP addresses in range")
	}

	startInt := ipToUint32(startIP.To4())
	endInt := ipToUint32(endIP.To4())

	if startInt > endInt {
		return nil, fmt.Errorf("start IP must be less than end IP")
	}

	if endInt-startInt > 65536 {
		return nil, fmt.Errorf("range too large (max 65536 IPs)")
	}

	var ips []string
	for i := startInt; i <= endInt; i++ {
		ips = append(ips, uint32ToIP(i).String())
	}
	return ips, nil
}

func main() {
	cidr := flag.String("cidr", "", "CIDR range to expand (e.g., 192.168.1.0/24)")
	ipRange := flag.String("range", "", "IP range to expand (e.g., 192.168.1.1-192.168.1.50)")
	listIPs := flag.Bool("list", false, "List all IPs (max 65536)")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	flag.Parse()

	if *cidr == "" && *ipRange == "" {
		fmt.Fprintln(os.Stderr, "Error: -cidr or -range is required")
		flag.Usage()
		os.Exit(1)
	}

	if *cidr != "" {
		result, err := expandCIDR(*cidr, *listIPs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		if *jsonOutput {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(result)
		} else {
			fmt.Printf("CIDR:       %s\n", result.Input)
			fmt.Printf("Network:    %s\n", result.Network)
			fmt.Printf("Netmask:    %s\n", result.Netmask)
			fmt.Printf("Broadcast:  %s\n", result.Broadcast)
			fmt.Printf("First Host: %s\n", result.FirstHost)
			fmt.Printf("Last Host:  %s\n", result.LastHost)
			fmt.Printf("Total:      %d usable hosts\n", result.TotalHosts)
			
			if *listIPs && len(result.IPs) > 0 {
				fmt.Println("\nIP Addresses:")
				for _, ip := range result.IPs {
					fmt.Println(ip)
				}
			}
		}
	} else if *ipRange != "" {
		ips, err := expandRange(*ipRange)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		if *jsonOutput {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(map[string]interface{}{
				"range": *ipRange,
				"total": len(ips),
				"ips":   ips,
			})
		} else {
			fmt.Printf("Range: %s (%d IPs)\n\n", *ipRange, len(ips))
			for _, ip := range ips {
				fmt.Println(ip)
			}
		}
	}
}
