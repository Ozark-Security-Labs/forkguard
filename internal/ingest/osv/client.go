// Copyright 2026 Ozark Security Labs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package osv

import (
	"archive/zip"
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

const (
	defaultAPIBaseURL     = "https://api.osv.dev"
	defaultStorageBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"
	maxAttempts           = 3
	maxHTTPBodyBytes      = 256 << 20
	maxHTTPErrorBytes     = 4 << 10
	maxZipFiles           = 100000
	maxZipJSONBytes       = 10 << 20
)

// Option configures an OSV client.
type Option func(*Client)

// Client is an HTTP client for OSV.dev APIs and bulk advisory downloads.
type Client struct {
	httpClient     *http.Client
	apiBaseURL     string
	storageBaseURL string
	backoff        func(int) time.Duration
}

// New constructs an OSV API client.
func New(opts ...Option) *Client {
	c := &Client{
		httpClient:     &http.Client{Timeout: 30 * time.Second},
		apiBaseURL:     defaultAPIBaseURL,
		storageBaseURL: defaultStorageBaseURL,
		backoff:        retryBackoff,
	}
	for _, opt := range opts {
		opt(c)
	}

	return c
}

// WithHTTPClient overrides the HTTP client used for requests.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) {
		if httpClient != nil {
			c.httpClient = httpClient
		}
	}
}

// WithBaseURL overrides the OSV API base URL.
func WithBaseURL(baseURL string) Option {
	return func(c *Client) {
		c.apiBaseURL = strings.TrimRight(baseURL, "/")
	}
}

// WithStorageBaseURL overrides the OSV bulk storage base URL.
func WithStorageBaseURL(baseURL string) Option {
	return func(c *Client) {
		c.storageBaseURL = strings.TrimRight(baseURL, "/")
	}
}

// WithBackoff overrides retry sleep durations. It is primarily useful in tests.
func WithBackoff(backoff func(int) time.Duration) Option {
	return func(c *Client) {
		if backoff != nil {
			c.backoff = backoff
		}
	}
}

// QueryByRepo queries OSV for vulnerabilities associated with a source repo.
func (c *Client) QueryByRepo(ctx context.Context, repoURL string) ([]Vulnerability, error) {
	vulns, err := c.queryVulnerabilities(ctx, func(pageToken string) any {
		return queryRequest{Repo: repoURL, PageToken: pageToken}
	})
	if err == nil || !isHTTPStatus(err, http.StatusBadRequest) {
		return vulns, err
	}

	return c.queryVulnerabilities(ctx, func(pageToken string) any {
		return gitPackageQueryRequest{
			Package:   Package{Ecosystem: "GIT", Name: repoURL},
			PageToken: pageToken,
		}
	})
}

func (c *Client) queryVulnerabilities(ctx context.Context, payload func(pageToken string) any) ([]Vulnerability, error) {
	var vulns []Vulnerability
	pageToken := ""
	for {
		var response queryResponse
		if err := c.postJSON(ctx, "/v1/query", payload(pageToken), &response); err != nil {
			return nil, err
		}
		vulns = append(vulns, response.Vulns...)
		if response.NextPageToken == "" {
			break
		}
		pageToken = response.NextPageToken
	}

	return vulns, nil
}

// DownloadEcosystem downloads and decodes an OSV ecosystem all.zip archive.
func (c *Client) DownloadEcosystem(ctx context.Context, ecosystem string) ([]Vulnerability, error) {
	archiveURL, err := url.JoinPath(c.storageBaseURL, path.Clean(ecosystem), "all.zip")
	if err != nil {
		return nil, fmt.Errorf("build ecosystem download URL: %w", err)
	}
	body, err := c.getBytes(ctx, archiveURL)
	if err != nil {
		return nil, err
	}

	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("open OSV ecosystem zip: %w", err)
	}
	if len(reader.File) > maxZipFiles {
		return nil, fmt.Errorf("OSV ecosystem zip contains %d files, limit is %d", len(reader.File), maxZipFiles)
	}

	vulns := make([]Vulnerability, 0, len(reader.File))
	for _, file := range reader.File {
		if file.FileInfo().IsDir() || !strings.HasSuffix(file.Name, ".json") {
			continue
		}
		vuln, err := readZipVulnerability(file)
		if err != nil {
			return nil, err
		}
		vulns = append(vulns, vuln)
	}

	return vulns, nil
}

func (c *Client) postJSON(ctx context.Context, endpoint string, payload any, target any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode OSV request: %w", err)
	}

	requestURL := strings.TrimRight(c.apiBaseURL, "/") + endpoint
	responseBody, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		return req, nil
	})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(responseBody, target); err != nil {
		return fmt.Errorf("decode OSV response: %w", err)
	}

	return nil
}

func (c *Client) getBytes(ctx context.Context, requestURL string) ([]byte, error) {
	return c.doWithRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/zip")
		return req, nil
	})
}

func (c *Client) doWithRetry(ctx context.Context, buildRequest func() (*http.Request, error)) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, err := buildRequest()
		if err != nil {
			return nil, fmt.Errorf("build OSV request: %w", err)
		}
		body, retry, err := c.do(req)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry || attempt == maxAttempts-1 {
			break
		}
		if err := sleep(ctx, c.backoff(attempt)); err != nil {
			return nil, err
		}
	}

	return nil, lastErr
}

func (c *Client) do(req *http.Request) ([]byte, bool, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("send OSV request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, readErr := readLimited(resp.Body, maxHTTPErrorBytes)
		if readErr != nil {
			return nil, false, readErr
		}
		retry := resp.StatusCode >= 500
		return nil, retry, httpError{StatusCode: resp.StatusCode, Body: sanitizeRemoteBody(string(body))}
	}

	body, err := readLimited(resp.Body, maxHTTPBodyBytes)
	if err != nil {
		return nil, false, err
	}
	return body, false, nil
}

func readZipVulnerability(file *zip.File) (Vulnerability, error) {
	if file.UncompressedSize64 > maxZipJSONBytes {
		return Vulnerability{}, fmt.Errorf("OSV zip entry %s is too large", file.Name)
	}
	r, err := file.Open()
	if err != nil {
		return Vulnerability{}, fmt.Errorf("open %s from OSV zip: %w", file.Name, err)
	}
	defer r.Close()

	limited := io.LimitReader(r, maxZipJSONBytes+1)
	var vuln Vulnerability
	if err := json.NewDecoder(limited).Decode(&vuln); err != nil {
		return Vulnerability{}, fmt.Errorf("decode %s from OSV zip: %w", file.Name, err)
	}

	return vuln, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read OSV response: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("OSV response exceeds %d byte limit", limit)
	}
	return body, nil
}

func sanitizeRemoteBody(body string) string {
	body = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(body)
	body = strings.Join(strings.Fields(body), " ")
	return body
}

func sleep(ctx context.Context, duration time.Duration) error {
	if duration <= 0 {
		return nil
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryBackoff(attempt int) time.Duration {
	base := 100 * time.Millisecond * time.Duration(1<<attempt)
	jitterMax := big.NewInt(int64(base / 2))
	jitter, err := cryptorand.Int(cryptorand.Reader, jitterMax)
	if err != nil {
		return base
	}

	return base + time.Duration(jitter.Int64())
}

type httpError struct {
	StatusCode int
	Body       string
}

func (e httpError) Error() string {
	return fmt.Sprintf("OSV request failed with status %d: %s", e.StatusCode, e.Body)
}

func isHTTPStatus(err error, status int) bool {
	var httpErr httpError
	return errors.As(err, &httpErr) && httpErr.StatusCode == status
}

type queryRequest struct {
	Repo      string `json:"repo"`
	PageToken string `json:"page_token,omitempty"`
}

type gitPackageQueryRequest struct {
	Package   Package `json:"package"`
	PageToken string  `json:"page_token,omitempty"`
}

type queryResponse struct {
	Vulns         []Vulnerability `json:"vulns"`
	NextPageToken string          `json:"next_page_token,omitempty"`
}
