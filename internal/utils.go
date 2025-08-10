package internal

import (
	"crypto/tls"
	"fmt"
	"strconv"
	"strings"
)

func Sum(arr []int64) int64 {
	var result int64
	for i := 0; i < len(arr); i++ {
		result += arr[i]
	}
	return result
}

// CipherSuiteToName converts cipher suite ID to human-readable name
func CipherSuiteToName(cipherSuite uint16) string {
	switch cipherSuite {
	// TLS 1.3 cipher suites
	case tls.TLS_AES_128_GCM_SHA256:
		return "TLS_AES_128_GCM_SHA256"
	case tls.TLS_AES_256_GCM_SHA384:
		return "TLS_AES_256_GCM_SHA384"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "TLS_CHACHA20_POLY1305_SHA256"

	// TLS 1.2 cipher suites (common ones)
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	case tls.TLS_RSA_WITH_AES_128_GCM_SHA256:
		return "TLS_RSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_RSA_WITH_AES_256_GCM_SHA384:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384"

	default:
		return fmt.Sprintf("UNKNOWN_CIPHER_0x%04X", cipherSuite)
	}
}

// ParseCipherSuites converts comma-separated cipher names to cipher suite IDs
func ParseCipherSuites(cipherList string) ([]uint16, error) {
	if cipherList == "" {
		return nil, nil
	}

	cipherNames := strings.Split(cipherList, ",")
	var cipherSuites []uint16

	for _, name := range cipherNames {
		name = strings.TrimSpace(name)
		cipherID, err := nameToCipherSuite(name)
		if err != nil {
			return nil, fmt.Errorf("unsupported cipher suite: %s", name)
		}
		cipherSuites = append(cipherSuites, cipherID)
	}

	return cipherSuites, nil
}

// nameToCipherSuite converts cipher suite name to ID
func nameToCipherSuite(name string) (uint16, error) {
	switch strings.ToUpper(name) {
	// TLS 1.3
	case "TLS_AES_128_GCM_SHA256":
		return tls.TLS_AES_128_GCM_SHA256, nil
	case "TLS_AES_256_GCM_SHA384":
		return tls.TLS_AES_256_GCM_SHA384, nil
	case "TLS_CHACHA20_POLY1305_SHA256":
		return tls.TLS_CHACHA20_POLY1305_SHA256, nil

	// TLS 1.2
	case "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":
		return tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, nil
	case "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":
		return tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, nil
	case "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256":
		return tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, nil
	case "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":
		return tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, nil
	case "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384":
		return tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, nil
	case "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256":
		return tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, nil
	case "TLS_RSA_WITH_AES_128_GCM_SHA256":
		return tls.TLS_RSA_WITH_AES_128_GCM_SHA256, nil
	case "TLS_RSA_WITH_AES_256_GCM_SHA384":
		return tls.TLS_RSA_WITH_AES_256_GCM_SHA384, nil

	// Handle hex format (0x1301, etc.)
	default:
		if strings.HasPrefix(strings.ToUpper(name), "0X") {
			val, err := strconv.ParseUint(name[2:], 16, 16)
			if err != nil {
				return 0, err
			}
			return uint16(val), nil
		}
		return 0, fmt.Errorf("unknown cipher suite: %s", name)
	}
}
