package libv2ray

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	corenet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core"
	corestats "github.com/xtls/xray-core/features/stats"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
)

const delayProbeTimeout = 12 * time.Second

// QueryAllOutboundTrafficStats retrieves and resets all outbound traffic counters.
// Returns a single-line text in format: tag,direction,value;tag,direction,value;
// Returns an empty string if the stats manager is not initialized or no counters exist.
func (x *CoreController) QueryAllOutboundTrafficStats() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.stats == nil {
		return ""
	}

	var b strings.Builder

	x.stats.VisitCounters(func(name string, counter corestats.Counter) bool {
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[0] != "outbound" || parts[2] != "traffic" {
			return true
		}

		tag := parts[1]
		direct := parts[3]
		value := counter.Set(0)
		if value <= 0 {
			return true
		}

		b.WriteString(tag)
		b.WriteByte(',')
		b.WriteString(direct)
		b.WriteByte(',')
		b.WriteString(strconv.FormatInt(value, 10))
		b.WriteByte(';')
		return true
	})
	return b.String()
}

// MeasureDelay measures network latency to a specified URL through the current core instance
// Uses a 12-second timeout context and returns the round-trip time in milliseconds
// An error is returned if the connection fails or returns an unexpected status
func (x *CoreController) MeasureDelay(url string) (int64, error) {
	x.mu.Lock()
	instance := x.instance
	if instance == nil {
		x.mu.Unlock()
		return -1, errors.New("core instance is nil")
	}
	ctx, cancel := context.WithTimeout(x.probeContext, delayProbeTimeout)
	x.probes.Add(1)
	x.mu.Unlock()
	defer x.probes.Done()
	defer cancel()

	return measureInstDelay(ctx, instance, "", url)
}

// MeasureOutboundDelay measures the outbound delay for a given configuration and URL, through the first
// outbound of the configuration. All measurements run in one shared instance (see libv2ray_delay.go).
func MeasureOutboundDelay(ConfigureFileContent string, url string) (int64, error) {
	return measureOutboundDelay(context.Background(), ConfigureFileContent, url)
}

// MeasureOutboundDelayInBatch is MeasureOutboundDelay for a measurement of the batch with name batch, which
// CancelOutboundDelays ends at once. A measurement that its batch ends returns -1 without an error.
func MeasureOutboundDelayInBatch(batch string, ConfigureFileContent string, url string) (int64, error) {
	ctx := acquireDelayBatch(batch)
	defer releaseDelayBatch(batch)

	delay, err := measureOutboundDelay(ctx, ConfigureFileContent, url)
	if ctx.Err() != nil {
		return -1, nil
	}
	return delay, err
}

// measureOutboundDelay is MeasureOutboundDelay, which ends when ctx does, and like MeasureDelay gives its
// requests delayProbeTimeout in all.
func measureOutboundDelay(ctx context.Context, ConfigureFileContent string, url string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return -1, err
	}
	prefix := delayDefaultTag + "-" + strconv.FormatUint(delayMeasurements.Add(1), 10)
	content, tag, err := prefixOutboundTags(ConfigureFileContent, prefix)
	if err != nil {
		return -1, fmt.Errorf("config load error: %w", err)
	}
	config, err := coreserial.LoadJSONConfig(strings.NewReader(content))
	if err != nil {
		return -1, fmt.Errorf("config load error: %w", err)
	}

	inst, err := acquireDelayInstance(config)
	if err != nil {
		return -1, fmt.Errorf("instance creation failed: %w", err)
	}
	defer releaseDelayInstance()

	remove, err := addDelayOutbounds(inst, config.Outbound)
	defer remove()
	if err != nil {
		return -1, fmt.Errorf("outbound creation failed: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, delayProbeTimeout)
	defer cancel()
	return measureInstDelay(ctx, inst, tag, url)
}

// measureInstDelay measures the delay for an instance to a given URL, through the outbound with
// outboundTag, or as the instance routes it when outboundTag is empty
func measureInstDelay(ctx context.Context, inst *core.Instance, outboundTag string, url string) (int64, error) {
	if url == "" {
		url = "https://www.google.com/generate_204"
	}

	tr := &http.Transport{
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   false,
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			// Dials can outlive individual HTTP requests. Bind Xray's
			// connection to the shared probe context.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			dest, err := corenet.ParseDestination(fmt.Sprintf("%s:%s", network, addr))
			if err != nil {
				return nil, err
			}
			if outboundTag != "" {
				// A session content for each dial: the dispatcher clears the tag in the one it reads.
				dialCtx := session.SetForcedOutboundTagToContext(session.ContextWithContent(ctx, &session.Content{}), outboundTag)
				return core.Dial(dialCtx, inst, dest)
			}
			return core.Dial(ctx, inst, dest)
		},
	}

	client := &http.Client{Transport: tr}

	var minDuration int64 = -1
	success := false
	var lastErr error

	defer tr.CloseIdleConnections()

	const attempts = 2
	for i := 0; i < attempts; i++ {
		if ctx.Err() != nil {
			break
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return -1, fmt.Errorf("failed to create HTTP request: %w", err)
		}

		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			resp.Body.Close()
			lastErr = fmt.Errorf("invalid status: %s", resp.Status)
			continue
		}

		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("failed to read response body: %w", err)
			continue
		}

		duration := time.Since(start).Milliseconds()
		if !success || duration < minDuration {
			minDuration = duration
		}

		success = true
	}
	if err := ctx.Err(); err != nil && (!success || errors.Is(err, context.Canceled)) {
		return -1, err
	}
	if !success {
		return -1, lastErr
	}
	return minDuration, nil
}
