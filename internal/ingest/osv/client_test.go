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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestQueryByRepo(t *testing.T) {
	fixture := loadFixture(t)
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/v1/query" {
			t.Fatalf("path = %s, want /v1/query", r.URL.Path)
		}
		var request queryRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("Decode() error = %v", err)
		}
		if request.Repo != "https://github.com/openssl/openssl" {
			t.Fatalf("repo = %q", request.Repo)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[` + string(fixture) + `]}`))
	}))
	defer server.Close()

	client := New(WithBaseURL(server.URL), WithBackoff(noBackoff))
	vulns, err := client.QueryByRepo(context.Background(), "https://github.com/openssl/openssl")
	if err != nil {
		t.Fatalf("QueryByRepo() error = %v", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1", requests)
	}
	if len(vulns) != 1 {
		t.Fatalf("len(vulns) = %d, want 1", len(vulns))
	}
	if vulns[0].ID != "CVE-2023-0464" {
		t.Fatalf("vuln ID = %q", vulns[0].ID)
	}
}

func TestQueryByRepoFallsBackToGitPackageQuery(t *testing.T) {
	fixture := loadFixture(t)
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		var request gitPackageQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatalf("Decode() error = %v", err)
		}
		if request.Package.Ecosystem != "GIT" || request.Package.Name != "https://github.com/openssl/openssl" {
			t.Fatalf("package query = %+v", request.Package)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[` + string(fixture) + `]}`))
	}))
	defer server.Close()

	client := New(WithBaseURL(server.URL), WithBackoff(noBackoff))
	vulns, err := client.QueryByRepo(context.Background(), "https://github.com/openssl/openssl")
	if err != nil {
		t.Fatalf("QueryByRepo() error = %v", err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
	if len(vulns) != 1 {
		t.Fatalf("len(vulns) = %d, want 1", len(vulns))
	}
}

func TestQueryByRepoRetriesServerErrors(t *testing.T) {
	fixture := loadFixture(t)
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			http.Error(w, "try again", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulns":[` + string(fixture) + `]}`))
	}))
	defer server.Close()

	client := New(WithBaseURL(server.URL), WithBackoff(noBackoff))
	vulns, err := client.QueryByRepo(context.Background(), "https://github.com/openssl/openssl")
	if err != nil {
		t.Fatalf("QueryByRepo() error = %v", err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
	if len(vulns) != 1 {
		t.Fatalf("len(vulns) = %d, want 1", len(vulns))
	}
}

func TestDownloadEcosystem(t *testing.T) {
	fixture := loadFixture(t)
	archive := makeZip(t, "CVE-2023-0464.json", fixture)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/Go/all.zip" {
			t.Fatalf("path = %s, want /Go/all.zip", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(archive)
	}))
	defer server.Close()

	client := New(WithStorageBaseURL(server.URL), WithBackoff(noBackoff))
	vulns, err := client.DownloadEcosystem(context.Background(), "Go")
	if err != nil {
		t.Fatalf("DownloadEcosystem() error = %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("len(vulns) = %d, want 1", len(vulns))
	}
	if vulns[0].ID != "CVE-2023-0464" {
		t.Fatalf("vuln ID = %q", vulns[0].ID)
	}
}

func TestDownloadEcosystemRejectsOversizedJSONEntry(t *testing.T) {
	archive := makeZip(t, "huge.json", bytes.Repeat([]byte(" "), maxZipJSONBytes+1))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(archive)
	}))
	defer server.Close()

	client := New(WithStorageBaseURL(server.URL), WithBackoff(noBackoff))
	if _, err := client.DownloadEcosystem(context.Background(), "Go"); err == nil {
		t.Fatal("DownloadEcosystem() error = nil, want oversized entry error")
	}
}

func TestSanitizeRemoteBody(t *testing.T) {
	got := sanitizeRemoteBody("bad\nbody\twith   spaces")
	if got != "bad body with spaces" {
		t.Fatalf("sanitizeRemoteBody() = %q", got)
	}
}

func loadFixture(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "tests", "fixtures", "advisories", "sample-cve-osv.json")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}

	return contents
}

func makeZip(t *testing.T, name string, contents []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	file, err := writer.Create(name)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := file.Write(contents); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	return buf.Bytes()
}

func noBackoff(int) time.Duration {
	return 0
}
