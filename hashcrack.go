// hashcrack.go - Simple hash cracker with wordlist support
// Author: ByteCreeper (bytecreeper@proton.me)
// Usage: go run hashcrack.go -hash <hash> [-wordlist <file>] [-type <md5|sha1|sha256>] [-json]

package main

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

type CrackResult struct {
	Hash       string `json:"hash"`
	HashType   string `json:"hash_type"`
	Cracked    bool   `json:"cracked"`
	Plaintext  string `json:"plaintext,omitempty"`
	Attempts   int    `json:"attempts"`
	CrackTime  string `json:"crack_time"`
}

func identifyHashType(hash string) string {
	length := len(hash)
	switch length {
	case 32:
		return "md5"
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	default:
		return "unknown"
	}
}

func computeHash(plaintext string, hashType string) string {
	switch hashType {
	case "md5":
		h := md5.Sum([]byte(plaintext))
		return hex.EncodeToString(h[:])
	case "sha1":
		h := sha1.Sum([]byte(plaintext))
		return hex.EncodeToString(h[:])
	case "sha256":
		h := sha256.Sum256([]byte(plaintext))
		return hex.EncodeToString(h[:])
	default:
		return ""
	}
}

var commonPasswords = []string{
	"password", "123456", "12345678", "qwerty", "abc123", "monkey", "1234567",
	"letmein", "trustno1", "dragon", "baseball", "iloveyou", "master", "sunshine",
	"ashley", "bailey", "passw0rd", "shadow", "123123", "654321", "superman",
	"qazwsx", "michael", "football", "password1", "password123", "welcome",
	"jesus", "ninja", "mustang", "password2", "amanda", "thomas", "charlie",
	"andrew", "michelle", "love", "pepper", "daniel", "joshua", "maggie",
	"admin", "root", "toor", "pass", "test", "guest", "info", "mysql",
	"user", "administrator", "oracle", "ftp", "pi", "puppet", "ansible",
	"vagrant", "azureuser", "sa", "postgres", "ubnt", "support",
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
		if word != "" {
			words = append(words, word)
		}
	}
	return words, scanner.Err()
}

func main() {
	hash := flag.String("hash", "", "Hash to crack")
	hashType := flag.String("type", "", "Hash type (md5, sha1, sha256) - auto-detected if not specified")
	wordlist := flag.String("wordlist", "", "Path to wordlist file")
	jsonOutput := flag.Bool("json", false, "Output in JSON format")
	flag.Parse()

	if *hash == "" {
		fmt.Fprintln(os.Stderr, "Error: -hash is required")
		flag.Usage()
		os.Exit(1)
	}

	targetHash := strings.ToLower(*hash)
	
	// Auto-detect hash type if not specified
	detectedType := *hashType
	if detectedType == "" {
		detectedType = identifyHashType(targetHash)
		if detectedType == "unknown" {
			fmt.Fprintln(os.Stderr, "Error: Could not identify hash type. Please specify with -type")
			os.Exit(1)
		}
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
		words = commonPasswords
	}

	if !*jsonOutput {
		fmt.Printf("Hash: %s\n", targetHash)
		fmt.Printf("Type: %s (detected)\n", detectedType)
		fmt.Printf("Wordlist: %d words\n\n", len(words))
		fmt.Println("Cracking...")
	}

	startTime := time.Now()
	result := CrackResult{
		Hash:     targetHash,
		HashType: detectedType,
		Cracked:  false,
	}

	for i, word := range words {
		computed := computeHash(word, detectedType)
		result.Attempts = i + 1
		
		if computed == targetHash {
			result.Cracked = true
			result.Plaintext = word
			break
		}
	}

	result.CrackTime = time.Since(startTime).String()

	if *jsonOutput {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(result)
	} else {
		if result.Cracked {
			fmt.Printf("\n[SUCCESS] Hash cracked!\n")
			fmt.Printf("  Plaintext: %s\n", result.Plaintext)
			fmt.Printf("  Attempts: %d\n", result.Attempts)
			fmt.Printf("  Time: %s\n", result.CrackTime)
		} else {
			fmt.Printf("\n[FAILED] Hash not found in wordlist\n")
			fmt.Printf("  Attempts: %d\n", result.Attempts)
			fmt.Printf("  Time: %s\n", result.CrackTime)
		}
	}
}
