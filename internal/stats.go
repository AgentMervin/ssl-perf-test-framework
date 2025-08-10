package internal

import (
	"fmt"
	"os"
	"sort"
)

// CipherStatSummary holds cipher statistics for sorting
type CipherStatSummary struct {
	CipherSuite uint16
	Name        string
	Count       int64
	Percentage  float64
	AvgTime     int64
}

func (s *SSLHandshake) ShowStatistics() {
	fmt.Println()
	fmt.Printf("--- %s handshake statistics ---\n", s.Config.Endpoint)
	fmt.Printf("%d handshakes sent, finish: %d, fail: %d, time: %dms\n", s.State.Total, s.State.Finished, s.State.Failed, s.State.Elapsed)
	fmt.Printf("rtt min/avg/max: %d/%d/%d ms\n", s.State.Min, s.State.Avg, s.State.Max)

	// Show cipher suite statistics if we have any successful handshakes
	if s.State.Finished > 0 && len(s.State.CipherStats) > 0 {
		fmt.Println()
		fmt.Println("Cipher suite distribution:")

		// Create sorted list of cipher statistics
		var cipherSummaries []CipherStatSummary
		for cipherSuite, stats := range s.State.CipherStats {
			avgTime := Sum(stats.Samples) / stats.Count
			percentage := float64(stats.Count) / float64(s.State.Finished) * 100.0
			cipherSummaries = append(cipherSummaries, CipherStatSummary{
				CipherSuite: cipherSuite,
				Name:        CipherSuiteToName(cipherSuite),
				Count:       stats.Count,
				Percentage:  percentage,
				AvgTime:     avgTime,
			})
		}

		// Sort by count (descending)
		sort.Slice(cipherSummaries, func(i, j int) bool {
			return cipherSummaries[i].Count > cipherSummaries[j].Count
		})

		// Display cipher statistics
		for _, summary := range cipherSummaries {
			fmt.Printf("  %s: %d (%.1f%%) avg=%dms\n",
				summary.Name, summary.Count, summary.Percentage, summary.AvgTime)
		}
	}

	// Show ALPN statistics if available
	if len(s.State.ALPNStats) > 0 {
		fmt.Println()
		fmt.Println("ALPN protocols:")

		// Create sorted list of ALPN statistics
		type ALPNStat struct {
			Protocol   string
			Count      int64
			Percentage float64
		}

		var alpnStats []ALPNStat
		for protocol, count := range s.State.ALPNStats {
			percentage := float64(count) / float64(s.State.Finished) * 100.0
			alpnStats = append(alpnStats, ALPNStat{
				Protocol:   protocol,
				Count:      count,
				Percentage: percentage,
			})
		}

		// Sort by count (descending)
		sort.Slice(alpnStats, func(i, j int) bool {
			return alpnStats[i].Count > alpnStats[j].Count
		})

		// Display ALPN statistics
		for _, stat := range alpnStats {
			if stat.Protocol == "" {
				fmt.Printf("  (none): %d (%.1f%%)\n", stat.Count, stat.Percentage)
			} else {
				fmt.Printf("  %s: %d (%.1f%%)\n", stat.Protocol, stat.Count, stat.Percentage)
			}
		}
	}

	os.Exit(0)
}
