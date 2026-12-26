// Package anomaly computes rolling 7-day device baselines and detects upload
// spikes, new IoT countries, 10-second lateral scans, periodic beaconing, and
// high-entropy DNS tunneling / DGA domains.
package anomaly

import (
	"math"
	"sort"

	"github.com/homesnitch/homesnitch/internal/model"
)

const (
	// MinimumUploadSpikeBytes avoids alert spam on quiet smart plugs/bulbs.
	MinimumUploadSpikeBytes float64 = 25 * 1024 * 1024
)

// DeviceBaseline summarizes historical hourly outbound volume for one device.
type DeviceBaseline struct {
	HoursObserved int
	MeanOut       float64
	StdDevOut     float64
	MedianOut     float64
	MADOut        float64
}

// ComputeBaseline calculates mean, population standard deviation, median, and
// MAD over hourly traffic buckets.
func ComputeBaseline(points []model.TrafficPoint) DeviceBaseline {
	if len(points) == 0 {
		return DeviceBaseline{}
	}
	vals := make([]float64, 0, len(points))
	var sum float64
	for _, p := range points {
		v := float64(p.BytesOut)
		if v < 0 {
			v = 0
		}
		vals = append(vals, v)
		sum += v
	}
	n := float64(len(vals))
	mean := sum / n

	var sq float64
	for _, v := range vals {
		d := v - mean
		sq += d * d
	}
	stddev := math.Sqrt(sq / n)

	sort.Float64s(vals)
	median := sortedMedian(vals)
	devs := make([]float64, len(vals))
	for i, v := range vals {
		devs[i] = math.Abs(v - median)
	}
	sort.Float64s(devs)
	mad := sortedMedian(devs) * 1.4826

	return DeviceBaseline{
		HoursObserved: len(vals),
		MeanOut:       mean,
		StdDevOut:     stddev,
		MedianOut:     median,
		MADOut:        mad,
	}
}

func sortedMedian(sorted []float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	mid := n / 2
	if n%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

// UploadSpikeThreshold returns max(mean + 3*stddev, 25 MB).
func UploadSpikeThreshold(b DeviceBaseline) float64 {
	th := b.MeanOut + 3*b.StdDevOut
	if th < MinimumUploadSpikeBytes {
		return MinimumUploadSpikeBytes
	}
	return th
}

// IntervalStats summarizes inter-arrival intervals in seconds for beaconing.
type IntervalStats struct {
	Count  int
	Mean   float64
	StdDev float64
	CV     float64
}

// ComputeIntervalStats computes inter-arrival mean, stddev, and Coefficient of
// Variation (stddev / mean) across sorted timestamps (in seconds).
func ComputeIntervalStats(timestampsSec []float64) (IntervalStats, bool) {
	if len(timestampsSec) < 2 {
		return IntervalStats{}, false
	}
	cp := append([]float64(nil), timestampsSec...)
	sort.Float64s(cp)
	intervals := make([]float64, 0, len(cp)-1)
	var sum float64
	for i := 1; i < len(cp); i++ {
		dt := cp[i] - cp[i-1]
		if dt <= 0 {
			continue
		}
		intervals = append(intervals, dt)
		sum += dt
	}
	if len(intervals) < 2 {
		return IntervalStats{}, false
	}
	mean := sum / float64(len(intervals))
	if mean <= 0 {
		return IntervalStats{}, false
	}
	var sq float64
	for _, dt := range intervals {
		d := dt - mean
		sq += d * d
	}
	stddev := math.Sqrt(sq / float64(len(intervals)))
	return IntervalStats{
		Count:  len(intervals),
		Mean:   mean,
		StdDev: stddev,
		CV:     stddev / mean,
	}, true
}

// ShannonEntropy returns bits-per-character entropy for a lowercase label.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
