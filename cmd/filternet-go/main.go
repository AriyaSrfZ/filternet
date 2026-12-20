package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/v7lthronyx1/filternet/pkg/filternet"
)

func main() {
	outHTML := flag.String("o", "filternet-report.html", "Output HTML forensic report path")
	outJSON := flag.String("json", "", "Optional output JSON path")
	lang := flag.String("lang", "fa", "Default report language (fa or en)")
	region := flag.String("region", "global", "Region profile to fetch dynamically (ir, cn, ru, tr, af, id, br, global)")
	regionURL := flag.String("region-url", "", "Optional custom region config URL template")
	iface := flag.String("i", "", "Network interface name or source IPv4 to bind")
	srcIP := flag.String("source-ip", "", "Explicit local IPv4 source address")
	redact := flag.Bool("redact", true, "Mask local/subscriber IP addresses in report")
	quick := flag.Bool("quick", false, "Skip slow cloud endpoints and shorten speedtest")
	noSpeed := flag.Bool("no-speedtest", false, "Skip domestic vs international throughput test")
	opLabel := flag.String("operator", "", "Optional ISP/operator label")
	verFlag := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *verFlag {
		fmt.Printf("%s Go Engine v%s (%s) by %s\n", filternet.AppName, filternet.Version, filternet.Brand, filternet.Author)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()

	opts := filternet.Options{
		OutputHTMLPath:  *outHTML,
		OutputJSONPath:  *outJSON,
		WriteHTML:       true,
		Lang:            *lang,
		Region:          *region,
		RegionConfigURL: *regionURL,
		InterfaceName:   *iface,
		SourceIP:        *srcIP,
		RedactIP:        *redact,
		Quick:           *quick,
		SkipSpeedtest:   *noSpeed,
		OperatorLabel:   *opLabel,
		OnProgress: func(p filternet.Progress) {
			fmt.Fprintf(os.Stderr, "[%3d%%] %s: %s\n", p.Percent, strings.ToUpper(p.Stage), p.Detail)
		},
	}

	rep, err := filternet.Run(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FilterNet Go Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\n%s v%s (%s) — Go Forensic Engine\n", rep.App, rep.Version, rep.Brand)
	fmt.Printf("Region           : %s (%s)\n", rep.Region, rep.RegionConfigSource)
	fmt.Printf("Verdict          : %s (Score: %d/100, Severity: %s)\n", rep.Summary.RootCauseVerdict, rep.Summary.HealthScore, rep.Summary.CensorshipSeverity)
	fmt.Printf("Domestic         : %.2f Mbps ↓ (1-conn %.2f / %d-conn %.2f)", rep.Speedtest.Domestic.DownloadMbps, rep.Speedtest.Domestic.SingleStreamMbps, rep.Speedtest.Domestic.MultiStreamCount, rep.Speedtest.Domestic.MultiStreamMbps)
	if rep.Speedtest.Domestic.UploadSupported {
		fmt.Printf(" / %.2f Mbps ↑", rep.Speedtest.Domestic.UploadMbps)
	}
	fmt.Printf(" (p50 %.1f ms | %s)\n", rep.Speedtest.DomesticTier.MedianMs, rep.Speedtest.Domestic.Provider)
	fmt.Printf("International    : %.2f Mbps ↓ (1-conn %.2f / %d-conn %.2f)", rep.Speedtest.International.DownloadMbps, rep.Speedtest.International.SingleStreamMbps, rep.Speedtest.International.MultiStreamCount, rep.Speedtest.International.MultiStreamMbps)
	if rep.Speedtest.International.UploadSupported {
		fmt.Printf(" / %.2f Mbps ↑", rep.Speedtest.International.UploadMbps)
	}
	fmt.Printf(" (p50 %.1f ms | %s)\n", rep.Speedtest.ForeignTier.MedianMs, rep.Speedtest.International.Provider)
	fmt.Printf("Evasion / Stack  : %s (%s)\n", strings.Join(rep.Summary.RecommendedProtocols, ", "), rep.Summary.RecommendedFragment)
	fmt.Printf("HTML Report Path : %s\n", rep.HTMLPath)
}
