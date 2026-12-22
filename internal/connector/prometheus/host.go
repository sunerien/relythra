package prometheus

import (
	"strconv"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
)

// HostScrapeMaxAgeSeconds is an exclusive bound at each evaluation time.
const HostScrapeMaxAgeSeconds = 15

func hostExpression(raw string, cpu bool) string {
	const group = "(host_id, instance)"
	value := "max by " + group + " (" + raw + ")"
	membership := " and (count by " + group + " (" + raw + ") == 1)"
	if cpu {
		// rate can outlive a vanished counter or omit one with only a single
		// sample. Reject the whole host if the two sets of inputs differ.
		rate := "rate(" + raw + "[5m])"
		value = "sum by " + group + " (" + rate + ")"
		// A short counter history can make a five-minute rate misleadingly
		// low. Require a sample in the first 15 seconds of the window too.
		early := "present_over_time(" + raw + "[15s] offset 285s)"
		membership = " unless on " + group + " ((" + rate + " unless " + raw + ") or (" + raw + " unless " + rate + ") or (" + raw + " unless " + early + "))"
	}
	// Test raw sample timestamps. Applying timestamp to the aggregation
	// would return the evaluation time, including for old lookback values.
	timestamps := "(timestamp(" + raw + "))"
	return value + membership +
		" and (min by " + group + " " + timestamps + " > time() - " + strconv.Itoa(HostScrapeMaxAgeSeconds) + ")" +
		" and (max by " + group + " " + timestamps + " <= time())"
}

func validRuntimeGrid(series Series, q datasource.NormalizedQuery, queryType string, keys ...string) bool {
	if len(series.Labels) != len(keys) {
		return false
	}
	for _, key := range keys {
		value := series.Labels[key]
		if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
			return false
		}
	}
	start, points := q.End, 1
	if queryType == datasource.QueryTypeRange {
		start = q.Start
		points = int(q.End.Sub(start)/q.Step) + 1
	}
	if len(series.Samples) != points {
		return false
	}
	for i, sample := range series.Samples {
		if sample.Value < 0 || !sample.Timestamp.Equal(start.Add(time.Duration(i)*q.Step)) {
			return false
		}
	}
	return true
}
