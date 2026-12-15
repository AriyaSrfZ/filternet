package filternet

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type LatencyTier struct {
	Label     string    `json:"label"`
	Target    string    `json:"target"`
	SamplesMs []float64 `json:"samples_ms"`
	MedianMs  float64   `json:"median_ms"`
	JitterMs  float64   `json:"jitter_ms"`
	LossPct   float64   `json:"loss_pct"`
	Sent      int       `json:"sent"`
	Received  int       `json:"received"`
	OK        bool      `json:"ok"`
	Err       string    `json:"err,omitempty"`
}

type SpeedtestSide struct {
	Scope           string    `json:"scope"`
	Provider        string    `json:"provider"`
	Host            string    `json:"host"`
	TargetIP        string    `json:"target_ip"`
	OK              bool      `json:"ok"`
	DownloadMbps    float64   `json:"download_mbps"`
	UploadMbps      float64   `json:"upload_mbps"`
	UploadSupported bool      `json:"upload_supported"`
	TTFBMs          float64   `json:"ttfb_ms"`
	BytesDown       int64     `json:"bytes_down"`
	BytesUp         int64     `json:"bytes_up"`
	DurationSec     float64   `json:"duration_sec"`
	SamplesMbps     []float64 `json:"samples_mbps"`
	Err             string    `json:"err,omitempty"`
}

type SpeedtestReport struct {
	LocalGateway    LatencyTier   `json:"local_gateway"`
	DomesticTier    LatencyTier   `json:"domestic_tier"`
	ForeignTier     LatencyTier   `json:"foreign_tier"`
	Domestic        SpeedtestSide `json:"domestic"`
	International   SpeedtestSide `json:"international"`
	DownloadRatio   float64       `json:"download_ratio_ir_to_ext"`
	LatencyDiffMs   float64       `json:"latency_diff_ms"`
	BandwidthGapPct float64       `json:"bandwidth_gap_pct"`
}

type speedEndpoint struct {
	provider string
	host     string
	fallback string
	path     string
	port     int
	useTLS   bool
}

func MeasureTCPBurst(ctx context.Context, pn *ProbeNet, label, ip string, port, count int, timeout time.Duration, acceptRefused bool) LatencyTier {
	tier := LatencyTier{
		Label:  label,
		Target: net.JoinHostPort(ip, strconv.Itoa(port)),
		Sent:   count,
	}
	if ip == "" || count <= 0 {
		tier.LossPct = 100.0
		tier.Err = "empty target"
		return tier
	}
	var samples []float64
	var lastErr string
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err().Error()
			break
		}
		conn, rtt, err := pn.DialTCP(ctx, ip, port, timeout, true)
		if err == nil {
			_ = conn.Close()
			samples = append(samples, rtt)
		} else if acceptRefused && rtt > 0 && rtt < 60 && !isTimeoutErr(err) {
			samples = append(samples, rtt)
		} else {
			lastErr = CompactNetErr(err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	tier.Received = len(samples)
	tier.SamplesMs = samples
	tier.LossPct = round2(100.0 * float64(count-len(samples)) / float64(count))
	if len(samples) == 0 {
		tier.Err = lastErr
		return tier
	}
	tier.OK = true
	tier.MedianMs = medianFloat64(samples)
	tier.JitterMs = stdevFloat64(samples)
	return tier
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	m := len(cp) / 2
	if len(cp)%2 == 1 {
		return round2(cp[m])
	}
	return round2((cp[m-1] + cp[m]) / 2.0)
}

func stdevFloat64(vals []float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	var sum float64
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	var sq float64
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	return round2(math.Sqrt(sq / float64(len(vals)-1)))
}

func resolveHostCleanIP(ctx context.Context, pn *ProbeNet, host, fallback string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	if dohIP := ResolveDoHA(ctx, pn, host); dohIP != "" {
		return dohIP
	}
	rctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(rctx, "ip4", host)
	if err == nil {
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				if fallback != "" && (v4.String() == "10.10.34.36" || v4.String() == "10.10.34.34" || v4.String() == "10.10.34.35") {
					return fallback
				}
				return v4.String()
			}
		}
	}
	return fallback
}

func RunMultiStreamDownload(ctx context.Context, pn *ProbeNet, scope string, ep speedEndpoint, duration time.Duration, redact bool) SpeedtestSide {
	side := SpeedtestSide{
		Scope:    scope,
		Provider: ep.provider,
		Host:     ep.host,
	}
	targetIP := resolveHostCleanIP(ctx, pn, ep.host, ep.fallback)
	if targetIP == "" {
		side.Err = "failed to resolve endpoint"
		return side
	}
	dispIP := targetIP
	if redact {
		dispIP = RedactIP(dispIP)
	}
	side.TargetIP = dispIP

	runCtx, cancel := context.WithTimeout(ctx, duration+2500*time.Millisecond)
	defer cancel()

	var totalBytes atomic.Int64
	var firstByteNs atomic.Int64
	startTime := time.Now()
	streams := 2
	maxTotalBytes := int64(12 * 1024 * 1024)

	var samples []float64
	var sampMu sync.Mutex
	sampDone := make(chan struct{})
	go func() {
		defer close(sampDone)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		var lastBytes int64
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				cur := totalBytes.Load()
				delta := cur - lastBytes
				lastBytes = cur
				mbps := round2((float64(delta) * 8.0) / (0.25 * 1_000_000.0))
				sampMu.Lock()
				samples = append(samples, mbps)
				sampMu.Unlock()
				if time.Since(startTime) >= duration || cur >= maxTotalBytes {
					cancel()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	var errMu sync.Mutex
	var firstErr string
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(streamIdx int) {
			defer wg.Done()
			reqStart := time.Now()
			scheme := "http"
			if ep.useTLS {
				scheme = "https"
			}
			hostHeader := ep.host
			if (ep.useTLS && ep.port != 443) || (!ep.useTLS && ep.port != 80) {
				hostHeader = net.JoinHostPort(ep.host, strconv.Itoa(ep.port))
			}
			tr := &http.Transport{
				DisableKeepAlives: true,
				ForceAttemptHTTP2: false,
				DialContext: func(dctx context.Context, _ string, _ string) (net.Conn, error) {
					c, _, err := pn.DialTCP(dctx, targetIP, ep.port, 3500*time.Millisecond, true)
					return c, err
				},
				TLSClientConfig: &tls.Config{
					ServerName:         ep.host,
					InsecureSkipVerify: false,
					MinVersion:         tls.VersionTLS12,
				},
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: duration + 2*time.Second}

			req, reqErr := http.NewRequestWithContext(runCtx, http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, hostHeader, ep.path), nil)
			if reqErr != nil {
				return
			}
			req.Host = ep.host
			req.Header.Set("User-Agent", "Mozilla/5.0 FilterNet/2.1")
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", streamIdx*6291456, streamIdx*6291456+6291455))
			resp, doErr := client.Do(req)
			if doErr != nil {
				errMu.Lock()
				if firstErr == "" {
					firstErr = doErr.Error()
				}
				errMu.Unlock()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				errMu.Lock()
				if firstErr == "" {
					firstErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
				}
				errMu.Unlock()
				return
			}
			buf := make([]byte, 32*1024)
			for {
				n, rErr := resp.Body.Read(buf)
				if n > 0 {
					firstByteNs.CompareAndSwap(0, time.Since(reqStart).Nanoseconds())
					if totalBytes.Add(int64(n)) >= maxTotalBytes {
						cancel()
						return
					}
				}
				if rErr != nil {
					break
				}
			}
		}(i)
	}
	wg.Wait()
	cancel()
	<-sampDone

	elapsed := time.Since(startTime).Seconds()
	if elapsed < 0.05 {
		elapsed = 0.05
	}
	dlBytes := totalBytes.Load()
	side.BytesDown = dlBytes
	side.DurationSec = round2(elapsed)
	if fb := firstByteNs.Load(); fb > 0 {
		side.TTFBMs = round2(float64(fb) / 1_000_000.0)
	}
	if dlBytes > 0 {
		side.OK = true
		side.DownloadMbps = round2((float64(dlBytes) * 8.0) / (elapsed * 1_000_000.0))
		sampMu.Lock()
		if len(samples) < 2 {
			samples = []float64{side.DownloadMbps, side.DownloadMbps}
		}
		sampMu.Unlock()
	} else if firstErr != "" {
		side.Err = firstErr
	} else {
		side.Err = "0 bytes transferred"
	}
	sampMu.Lock()
	side.SamplesMbps = samples
	sampMu.Unlock()
	return side
}

type uploadMeterReader struct {
	remaining int64
	uploaded  atomic.Int64
	chunk     []byte
}

func (u *uploadMeterReader) Read(p []byte) (int, error) {
	if u.remaining <= 0 {
		return 0, io.EOF
	}
	toSend := len(p)
	if int64(toSend) > u.remaining {
		toSend = int(u.remaining)
	}
	for off := 0; off < toSend; {
		copied := copy(p[off:toSend], u.chunk)
		off += copied
	}
	u.remaining -= int64(toSend)
	u.uploaded.Add(int64(toSend))
	return toSend, nil
}

func MeasureHTTPUpload(ctx context.Context, pn *ProbeNet, ep speedEndpoint, targetIP string, maxBytes int64, timeout time.Duration) (float64, int64, bool) {
	if targetIP == "" {
		return 0, 0, false
	}
	uCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	scheme := "http"
	if ep.useTLS {
		scheme = "https"
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, _ string, _ string) (net.Conn, error) {
			c, _, err := pn.DialTCP(dctx, targetIP, ep.port, 3*time.Second, true)
			return c, err
		},
		TLSClientConfig: &tls.Config{
			ServerName: ep.host,
			MinVersion: tls.VersionTLS12,
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}

	chunk := make([]byte, 16*1024)
	for i := range chunk {
		chunk[i] = 'F'
	}
	hostHeader := ep.host
	if (ep.useTLS && ep.port != 443) || (!ep.useTLS && ep.port != 80) {
		hostHeader = net.JoinHostPort(ep.host, strconv.Itoa(ep.port))
	}
	mr := &uploadMeterReader{remaining: maxBytes, chunk: chunk}
	req, err := http.NewRequestWithContext(uCtx, http.MethodPost, fmt.Sprintf("%s://%s%s", scheme, hostHeader, ep.path), mr)
	if err != nil {
		return 0, 0, false
	}
	req.Host = ep.host
	req.ContentLength = maxBytes
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "FilterNet/2.1")

	t0 := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(t0).Seconds()
	if elapsed < 0.005 {
		elapsed = 0.005
	}
	sent := mr.uploaded.Load()
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && sent > 0 {
			return round2((float64(sent) * 8.0) / (elapsed * 1_000_000.0)), sent, true
		}
	}
	if err == nil && sent > 0 {
		return round2((float64(sent) * 8.0) / (elapsed * 1_000_000.0)), sent, true
	}
	return 0, sent, false
}

func RunSpeedtestComparison(ctx context.Context, pn *ProbeNet, duration time.Duration, redact bool) SpeedtestReport {
	rep := SpeedtestReport{}
	gw := DetectDefaultGateway()
	if gw == "" {
		gw = "127.0.0.1"
	}

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		tier := MeasureTCPBurst(ctx, pn, "Local Gateway", gw, 80, 5, 1000*time.Millisecond, true)
		if redact && tier.Target != "" && !net.ParseIP(gw).IsLoopback() {
			tier.Target = RedactIP(gw) + ":80"
		}
		rep.LocalGateway = tier
	}()
	go func() {
		defer wg.Done()
		irIP := resolveHostCleanIP(ctx, pn, "mirror.arvancloud.ir", "185.143.234.235")
		rep.DomesticTier = MeasureTCPBurst(ctx, pn, "Domestic IR (ArvanCloud)", irIP, 443, 5, 2200*time.Millisecond, false)
	}()
	go func() {
		defer wg.Done()
		rep.ForeignTier = MeasureTCPBurst(ctx, pn, "Foreign Clean (Cloudflare)", "1.1.1.1", 443, 5, 2500*time.Millisecond, false)
	}()
	wg.Wait()

	irCandidates := []speedEndpoint{
		{provider: "IranServer Ubuntu Mirror", host: "mirror.iranserver.com", fallback: "185.255.89.114", path: "/ubuntu/ls-lR.gz", port: 80, useTLS: false},
		{provider: "ArvanCloud Mirror", host: "mirror.arvancloud.ir", fallback: "185.143.234.235", path: "/ubuntu/ls-lR.gz", port: 443, useTLS: true},
		{provider: "IR Archive Ubuntu", host: "ir.archive.ubuntu.com", fallback: "217.198.190.6", path: "/ubuntu/ls-lR.gz", port: 80, useTLS: false},
	}
	for _, cand := range irCandidates {
		res := RunMultiStreamDownload(ctx, pn, "domestic", cand, duration, redact)
		if res.OK && res.BytesDown >= 65536 {
			rep.Domestic = res
			break
		}
		if !rep.Domestic.OK {
			rep.Domestic = res
		}
	}

	extCandidates := []speedEndpoint{
		{provider: "Cloudflare Global Speedtest", host: "speed.cloudflare.com", fallback: "162.159.140.220", path: "/__down?bytes=6000000", port: 443, useTLS: true},
		{provider: "Vultr Amsterdam", host: "ams-nl-ping.vultr.com", fallback: "108.61.198.102", path: "/vultr.com.100MB.bin", port: 443, useTLS: true},
		{provider: "Hetzner FSN1", host: "fsn1-speed.hetzner.com", fallback: "78.46.170.2", path: "/100MB.bin", port: 443, useTLS: true},
	}
	var extCleanIP string
	for _, cand := range extCandidates {
		res := RunMultiStreamDownload(ctx, pn, "international", cand, duration, redact)
		if res.OK && res.BytesDown >= 65536 {
			rep.International = res
			extCleanIP = resolveHostCleanIP(ctx, pn, cand.host, cand.fallback)
			break
		}
		if !rep.International.OK {
			rep.International = res
		}
	}

	if rep.International.Host == "speed.cloudflare.com" && extCleanIP != "" {
		upEP := speedEndpoint{provider: "Cloudflare Upload", host: "speed.cloudflare.com", path: "/__up", port: 443, useTLS: true}
		upMbps, upBytes, upOK := MeasureHTTPUpload(ctx, pn, upEP, extCleanIP, 524288, 4500*time.Millisecond)
		rep.International.UploadMbps = upMbps
		rep.International.BytesUp = upBytes
		rep.International.UploadSupported = upOK
	}

	if rep.Domestic.DownloadMbps > 0 && rep.International.DownloadMbps > 0 {
		rep.DownloadRatio = round2(rep.Domestic.DownloadMbps / rep.International.DownloadMbps)
		if rep.Domestic.DownloadMbps > rep.International.DownloadMbps {
			rep.BandwidthGapPct = round2(((rep.Domestic.DownloadMbps - rep.International.DownloadMbps) / rep.Domestic.DownloadMbps) * 100.0)
		}
	}
	if rep.ForeignTier.MedianMs > 0 && rep.DomesticTier.MedianMs > 0 {
		rep.LatencyDiffMs = round2(rep.ForeignTier.MedianMs - rep.DomesticTier.MedianMs)
	}
	return rep
}
