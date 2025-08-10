package internal

import (
	"flag"
	"fmt"
	"os"
)

func (s *SSLHandshake) SetUsage() {
	flag.Usage = func() {
		fmt.Printf("%s v%s ( %s )\n\n", s.Metadata.Name, s.Metadata.Version, s.Metadata.URL)
		fmt.Println(s.Metadata.Description)
		fmt.Println()
		fmt.Println("Usage:")
		fmt.Printf("  %s [options] hostname:port\n", s.Metadata.Name)
		fmt.Println()
		fmt.Println("Options:")
		fmt.Printf("  -t <timeout>   SSL handshake timeout in milliseconds (default: %d)\n", s.Config.Timeout)
		fmt.Printf("  -n <name>      Server name indication value (default: unset)\n")
		fmt.Printf("  -c <count>     Stop after <count> SSL handshakes (default: %d)\n", s.Config.StopCount)
		fmt.Printf("  -i <interval>  Wait <interval> milliseconds between SSL handshakes (default: %d)\n", s.Config.Interval)
		fmt.Printf("  -cipher <list> Force specific cipher suites (comma-separated, optional)\n")
		fmt.Printf("  -v             Show detailed cipher and protocol information (optional)\n")
		fmt.Printf("  --mode <mode>  Testing mode: 'termination' (default) or 'inspection'\n")
		fmt.Printf("  --dest <host>  Destination hostname for inspection mode (required for inspection)\n")
		fmt.Printf("  --path <path>  HTTP path for inspection mode (default: \"/\")\n")
		fmt.Println()
		fmt.Println("Modes:")
		fmt.Println("  termination    Test TLS termination performance (TLS handshake only)")
		fmt.Println("  inspection     Test TLS inspection performance (TLS + HTTP request)")
		fmt.Println()
		fmt.Println("Examples:")
		fmt.Println("  TLS Termination:")
		fmt.Printf("    %s tuladhar.github.com:443\n", s.Metadata.Name)
		fmt.Printf("    %s -cipher \"TLS_AES_256_GCM_SHA384\" -v tuladhar.github.com:443\n", s.Metadata.Name)
		fmt.Println()
		fmt.Println("  TLS Inspection:")
		fmt.Printf("    %s --mode=inspection --dest=google.com 151.206.128.21:443\n", s.Metadata.Name)
		fmt.Printf("    %s --mode=inspection --dest=google.com --path=/search -c 5 -v 151.206.128.21:443\n", s.Metadata.Name)
		fmt.Println()
		fmt.Println("Supported Cipher Suites:")
		fmt.Println("  TLS 1.3:")
		fmt.Println("    TLS_AES_128_GCM_SHA256")
		fmt.Println("    TLS_AES_256_GCM_SHA384")
		fmt.Println("    TLS_CHACHA20_POLY1305_SHA256")
		fmt.Println("  TLS 1.2:")
		fmt.Println("    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
		fmt.Println("    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
		fmt.Println("    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
		fmt.Println("    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
		fmt.Println("    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
		fmt.Println("    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
	}
}

func (s *SSLHandshake) ParseFlag() {
	var cipherList string

	flag.Int64Var(&s.Config.Timeout, "t", s.Config.Timeout, "")
	flag.Int64Var(&s.Config.StopCount, "c", s.Config.StopCount, "")
	flag.Int64Var(&s.Config.Interval, "i", s.Config.Interval, "")
	flag.StringVar(&s.Config.ServerName, "n", "", "")
	flag.StringVar(&cipherList, "cipher", "", "")
	flag.BoolVar(&s.Config.Verbose, "v", false, "")
	flag.StringVar(&s.Config.Mode, "mode", "termination", "")
	flag.StringVar(&s.Config.DestHost, "dest", "", "")
	flag.StringVar(&s.Config.HttpPath, "path", "/", "")

	flag.Parse()
	if len(flag.Args()) != 1 {
		flag.Usage()
		os.Exit(1)
	}
	s.Config.Endpoint = flag.Args()[0]

	// Validate mode
	if s.Config.Mode != "termination" && s.Config.Mode != "inspection" {
		fmt.Printf("Error: Invalid mode '%s'. Must be 'termination' or 'inspection'\n", s.Config.Mode)
		flag.Usage()
		os.Exit(1)
	}

	// For inspection mode, destination host is required
	if s.Config.Mode == "inspection" && s.Config.DestHost == "" {
		fmt.Printf("Error: --dest is required for inspection mode\n")
		flag.Usage()
		os.Exit(1)
	}

	// Parse cipher suites if provided
	if cipherList != "" {
		cipherSuites, err := ParseCipherSuites(cipherList)
		if err != nil {
			fmt.Printf("Error parsing cipher suites: %v\n", err)
			flag.Usage()
			os.Exit(1)
		}
		s.Config.CipherSuites = cipherSuites
	}
}

func (s *SSLHandshake) InitCLI() {
	s.SetUsage()
	s.ParseFlag()
}
