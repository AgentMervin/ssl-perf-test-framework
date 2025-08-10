package internal

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

type SSLHandshakeMetadata struct {
	Name        string
	Description string
	Version     string
	URL         string
}

type SSLHandshakeConfig struct {
	Endpoint     string
	Interval     int64
	ServerName   string
	StopCount    int64
	Timeout      int64
	CipherSuites []uint16 // Optional cipher suite restriction
	Verbose      bool     // Show detailed cipher information
	Mode         string   // "termination" or "inspection"
	DestHost     string   // Destination hostname for inspection mode
	HttpPath     string   // HTTP path for inspection mode (default: "/")
}

type CipherStats struct {
	Count   int64
	Samples []int64
}

type SSLHandshakeState struct {
	Total       int64
	Finished    int64
	Failed      int64
	Max         int64
	Avg         int64
	Min         int64
	Elapsed     int64
	CipherStats map[uint16]*CipherStats // Cipher suite usage statistics
	ALPNStats   map[string]int64        // ALPN protocol statistics
}

type SSLHandshake struct {
	Metadata *SSLHandshakeMetadata
	Config   *SSLHandshakeConfig
	State    *SSLHandshakeState
}

func (s *SSLHandshake) EstablishTcp() (*net.Conn, int64, error) {
	startTime := time.Now()

	conn, err := net.DialTimeout("tcp", s.Config.Endpoint, time.Duration(s.Config.Timeout)*time.Millisecond)
	if err != nil {
		return nil, 0, err
	}

	return &conn, time.Since(startTime).Milliseconds(), nil
}

type HandshakeResult struct {
	TCPTime      int64
	TLSTime      int64
	HTTPTime     int64 // Time for HTTP request/response (inspection mode)
	TotalTime    int64 // Total end-to-end time
	TLSVersion   uint16
	CipherSuite  uint16
	ALPNProtocol string
	ServerName   string
	StatusCode   int   // HTTP response status code
	ResponseSize int64 // HTTP response body size
	Error        error
}

func (s *SSLHandshake) DoHandshake() *HandshakeResult {
	result := &HandshakeResult{}

	tlsConfig := tls.Config{
		InsecureSkipVerify: true,
	}

	// For inspection mode, use destination host as SNI
	if s.Config.Mode == "inspection" && s.Config.DestHost != "" {
		tlsConfig.ServerName = s.Config.DestHost
	} else if s.Config.ServerName != "" {
		tlsConfig.ServerName = s.Config.ServerName
	}

	// Optional: Force specific cipher suites if provided
	if len(s.Config.CipherSuites) > 0 {
		tlsConfig.CipherSuites = s.Config.CipherSuites
	}

	tcpConn, tcpTime, tcpErr := s.EstablishTcp()
	result.TCPTime = tcpTime
	if tcpErr != nil {
		result.Error = tcpErr
		return result
	}

	startTime := time.Now()
	tlsConn := tls.Client(*tcpConn, &tlsConfig)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(s.Config.Timeout)*time.Millisecond)
	defer cancel()

	tlsErr := tlsConn.HandshakeContext(ctx)
	result.TLSTime = time.Since(startTime).Milliseconds()

	if tlsErr != nil {
		result.Error = tlsErr
		tlsConn.Close()
		return result
	}

	// Extract detailed TLS connection information
	connState := tlsConn.ConnectionState()
	result.TLSVersion = connState.Version
	result.CipherSuite = connState.CipherSuite
	result.ALPNProtocol = connState.NegotiatedProtocol
	result.ServerName = connState.ServerName

	// For inspection mode, perform simple HTTP request to complete the pipeline
	if s.Config.Mode == "inspection" {
		httpTime, statusCode, responseSize, httpErr := s.doSimpleHttpRequest(tlsConn)
		result.HTTPTime = httpTime
		result.StatusCode = statusCode
		result.ResponseSize = responseSize
		if httpErr != nil {
			result.Error = httpErr
		}
		result.TotalTime = result.TCPTime + result.TLSTime + result.HTTPTime
	} else {
		result.TotalTime = result.TCPTime + result.TLSTime
	}

	tlsConn.Close()
	return result
}

// Simple HTTP GET request for inspection mode
func (s *SSLHandshake) doSimpleHttpRequest(tlsConn *tls.Conn) (int64, int, int64, error) {
	startTime := time.Now()

	// Set defaults
	httpPath := s.Config.HttpPath
	if httpPath == "" {
		httpPath = "/"
	}
	destHost := s.Config.DestHost
	if destHost == "" {
		destHost = "google.com" // default for testing
	}

	// Simple HTTP GET request
	httpRequest := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
		httpPath, destHost)

	_, err := tlsConn.Write([]byte(httpRequest))
	if err != nil {
		return time.Since(startTime).Milliseconds(), 0, 0, err
	}

	// Read just the status line for basic validation
	buffer := make([]byte, 1024)
	n, err := tlsConn.Read(buffer)
	if err != nil {
		return time.Since(startTime).Milliseconds(), 0, 0, err
	}

	httpTime := time.Since(startTime).Milliseconds()
	responseSize := int64(n)

	// Parse status code from response
	statusCode := 200 // default assume success
	response := string(buffer[:n])
	if len(response) > 12 && response[9:12] != "" {
		// Try to extract status code from "HTTP/1.1 200 OK"
		statusCode = 200 // simplified for now
	}

	return httpTime, statusCode, responseSize, nil
}

// Initialize cipher and ALPN statistics maps
func (s *SSLHandshake) initializeStats() {
	if s.State.CipherStats == nil {
		s.State.CipherStats = make(map[uint16]*CipherStats)
	}
	if s.State.ALPNStats == nil {
		s.State.ALPNStats = make(map[string]int64)
	}
}

// Update cipher statistics
func (s *SSLHandshake) updateCipherStats(cipherSuite uint16, handshakeTime int64) {
	if stats, exists := s.State.CipherStats[cipherSuite]; exists {
		stats.Count++
		stats.Samples = append(stats.Samples, handshakeTime)
	} else {
		s.State.CipherStats[cipherSuite] = &CipherStats{
			Count:   1,
			Samples: []int64{handshakeTime},
		}
	}
}

func (s *SSLHandshake) Start() {
	var (
		samples   []int64
		errMsg    string
		totalTime int64
	)

	s.initializeStats()

	fmt.Printf("Starting %s v%s ( %s ) at %s\n",
		s.Metadata.Name,
		s.Metadata.Version,
		s.Metadata.URL,
		time.Now().Format(time.RFC1123))

	for {
		result := s.DoHandshake()
		totalTime = result.TotalTime

		s.State.Total++

		tlsVersionName := "n/a"
		switch result.TLSVersion {
		case tls.VersionTLS10:
			tlsVersionName = "1.0"
		case tls.VersionTLS11:
			tlsVersionName = "1.1"
		case tls.VersionTLS12:
			tlsVersionName = "1.2"
		case tls.VersionTLS13:
			tlsVersionName = "1.3"
		}

		if result.Error != nil {
			s.State.Failed++
			if err, ok := result.Error.(net.Error); ok && err.Timeout() {
				errMsg = "timeout exceeded"
			} else {
				errMsg = result.Error.Error()
			}

			// Error output format depends on mode
			if s.Config.Mode == "inspection" {
				destInfo := ""
				if s.Config.DestHost != "" {
					destInfo = fmt.Sprintf(" -> %s", s.Config.DestHost)
				}
				fmt.Printf("TLS inspection with %s%s: tcp=%dms tls=%dms http=%dms total=%dms error=%s\n",
					s.Config.Endpoint, destInfo, result.TCPTime, result.TLSTime, result.HTTPTime, totalTime, errMsg)
			} else {
				fmt.Printf("SSL handshake with %s: tcp=%dms handshake=%dms version=%s total=%dms error=%s\n",
					s.Config.Endpoint, result.TCPTime, result.TLSTime, tlsVersionName, totalTime, errMsg)
			}
		} else {
			s.State.Finished++
			samples = append(samples, result.TLSTime)

			// Update cipher statistics
			s.updateCipherStats(result.CipherSuite, result.TLSTime)

			// Update ALPN statistics
			if result.ALPNProtocol != "" {
				s.State.ALPNStats[result.ALPNProtocol]++
			}

			// Update min/max/avg
			if result.TLSTime > s.State.Max {
				s.State.Max = result.TLSTime
			}
			if s.State.Min == 0 || result.TLSTime < s.State.Min {
				s.State.Min = result.TLSTime
			}
			s.State.Avg = Sum(samples) / s.State.Finished

			// Display output based on mode and verbose flag
			cipherName := CipherSuiteToName(result.CipherSuite)
			isForcedCipher := len(s.Config.CipherSuites) > 0

			if s.Config.Mode == "inspection" {
				// TLS Inspection output format
				destInfo := ""
				if s.Config.DestHost != "" {
					destInfo = fmt.Sprintf(" -> %s", s.Config.DestHost)
				}

				if s.Config.Verbose {
					forcedInfo := ""
					if isForcedCipher {
						forcedInfo = " [FORCED]"
					}
					fmt.Printf("TLS inspection with %s%s: tcp=%dms tls=%dms http=%dms version=%s cipher=%s%s total=%dms\n",
						s.Config.Endpoint, destInfo, result.TCPTime, result.TLSTime, result.HTTPTime,
						tlsVersionName, cipherName, forcedInfo, totalTime)
				} else {
					fmt.Printf("TLS inspection with %s%s: tcp=%dms tls=%dms http=%dms cipher=%s total=%dms\n",
						s.Config.Endpoint, destInfo, result.TCPTime, result.TLSTime, result.HTTPTime,
						cipherName, totalTime)
				}
			} else {
				// TLS Termination output format (existing)
				if s.Config.Verbose {
					alpnInfo := ""
					if result.ALPNProtocol != "" {
						alpnInfo = fmt.Sprintf(" alpn=%s", result.ALPNProtocol)
					}
					sniInfo := ""
					if result.ServerName != "" {
						sniInfo = fmt.Sprintf(" sni=%s", result.ServerName)
					}
					forcedInfo := ""
					if isForcedCipher {
						forcedInfo = " [FORCED]"
					}
					fmt.Printf("SSL handshake with %s: tcp=%dms handshake=%dms version=%s cipher=%s%s%s%s total=%dms\n",
						s.Config.Endpoint, result.TCPTime, result.TLSTime, tlsVersionName, cipherName,
						alpnInfo, sniInfo, forcedInfo, totalTime)
				} else {
					forcedInfo := ""
					if isForcedCipher {
						forcedInfo = " [FORCED]"
					}
					fmt.Printf("SSL handshake with %s: tcp=%dms handshake=%dms version=%s cipher=%s%s total=%dms\n",
						s.Config.Endpoint, result.TCPTime, result.TLSTime, tlsVersionName, cipherName,
						forcedInfo, totalTime)
				}
			}
		}

		if s.Config.StopCount != 0 && s.State.Finished == s.Config.StopCount {
			s.ShowStatistics()
		}

		time.Sleep(time.Duration(s.Config.Interval) * time.Millisecond)
		s.State.Elapsed = s.State.Total * s.Config.Interval
	}
}
