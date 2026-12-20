package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

type readLimits struct {
	Attempt, Total, RetryWait time.Duration
}

var (
	defaultReadLimits = readLimits{600 * time.Second, 1320 * time.Second, 120 * time.Second}
	githubAPI         = "https://api.github.com/"
)

type retryBudget struct {
	ExtraGETs int
	Wait      time.Duration
}

var processReadBudget retryBudget

type readFailure struct {
	Kind       string
	Status     int
	RetryAfter string
	Retryable  bool
}

func (failure *readFailure) Error() string {
	message := "GitHub read failed: " + failure.Kind
	if failure.Status != 0 {
		message += fmt.Sprintf(" HTTP %d", failure.Status)
	}
	return message
}

func retryStatus(status int) bool {
	return status == 500 || status == 502 || status == 503 || status == 504
}

func retryDelay(value string, attempt int, now time.Time) time.Duration {
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if date, err := http.ParseTime(value); err == nil {
		return max(0, date.Sub(now))
	}
	return time.Duration(1<<(attempt-1)) * time.Second
}

type readResult struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Status int    `json:"status"`
}

func githubAttempt(parent context.Context, method, path string, payload []byte, sink io.Writer, maximum int64, timeout time.Duration) (result readResult, err error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, githubAPI+path, bytes.NewReader(payload))
	if err != nil {
		return result, err
	}
	// The client drops this header when an artifact redirects to its storage host.
	if token := os.Getenv("GH_TOKEN"); token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	failure := func(err error) error {
		if parent.Err() != nil {
			return parent.Err()
		}
		// A redirect target carries a signed query; keep it out of public logs.
		if target, ok := errors.AsType[*url.Error](err); ok {
			err = target.Err
		}
		return &readFailure{Kind: err.Error(), Status: result.Status, Retryable: true}
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return result, failure(err)
	}
	defer response.Body.Close()
	result.Status = response.StatusCode
	if result.Status != http.StatusOK {
		return result, &readFailure{
			Kind: "HTTP response", Status: result.Status,
			RetryAfter: response.Header.Get("Retry-After"), Retryable: retryStatus(result.Status),
		}
	}
	digest := sha256.New()
	result.Bytes, err = io.Copy(io.MultiWriter(sink, digest), io.LimitReader(response.Body, maximum+1))
	if err != nil {
		return result, failure(err)
	}
	if result.Bytes > maximum {
		return result, &readFailure{Kind: "response size limit", Status: result.Status}
	}
	result.SHA256 = fmt.Sprintf("%x", digest.Sum(nil))
	return result, nil
}

func readGitHub(path string, sink *os.File, maximum int64, budget *retryBudget, limits readLimits, record func(map[string]any)) (readResult, error) {
	return readGitHubFile(context.Background(), path, sink, maximum, budget, limits, record)
}

func readGitHubFile(ctx context.Context, path string, sink *os.File, maximum int64, budget *retryBudget, limits readLimits, record func(map[string]any)) (readResult, error) {
	return retryGitHubRead(ctx, "GET", path, nil, sink, func() error {
		if _, err := sink.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return sink.Truncate(0)
	}, maximum, budget, limits, record)
}

func readGitHubJSON(ctx context.Context, method, path string, payload []byte, target any, budget *retryBudget) error {
	var body bytes.Buffer
	reset := func() error { body.Reset(); return nil }
	if _, err := retryGitHubRead(ctx, method, path, payload, &body, reset, publisherJSONLimit, budget, defaultReadLimits, nil); err != nil {
		return err
	}
	return uniqueJSON(&body, target)
}

func retryGitHubRead(ctx context.Context, method, path string, payload []byte, sink io.Writer, reset func() error, maximum int64, budget *retryBudget, limits readLimits, record func(map[string]any)) (readResult, error) {
	deadline := time.Now().Add(limits.Total)
	for attempt := 1; ; attempt++ {
		if err := reset(); err != nil {
			return readResult{}, err
		}
		result, err := githubAttempt(ctx, method, path, payload, sink, maximum, min(limits.Attempt, time.Until(deadline)))
		if record != nil {
			fields := map[string]any{"readAttempt": attempt, "readStatus": result.Status, "readBytes": result.Bytes, "readError": nil, "extraGETs": budget.ExtraGETs}
			if err != nil {
				fields["readError"] = err.Error()
			}
			record(fields)
		}
		if err == nil {
			return result, nil
		}
		var failure *readFailure
		if !errors.As(err, &failure) || !failure.Retryable || attempt == 3 || budget.ExtraGETs >= 8 {
			return readResult{}, err
		}
		delay := retryDelay(failure.RetryAfter, attempt, time.Now())
		if delay >= time.Until(deadline) || delay > limits.RetryWait-budget.Wait {
			return readResult{}, &readFailure{Kind: "retry budget exhausted", Status: failure.Status}
		}
		budget.ExtraGETs++
		budget.Wait += delay
		select {
		case <-ctx.Done():
			return readResult{}, ctx.Err()
		case <-time.After(delay):
		}
	}
}
