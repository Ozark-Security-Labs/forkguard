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

package logging

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestSetupWithWriterJSON(t *testing.T) {
	var buf bytes.Buffer
	logger := setupWithWriter("json", "debug", &buf)
	logger.Debug("configured", slog.String("component", "test"))

	var record map[string]string
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("json.Unmarshal() error = %v; output %q", err, buf.String())
	}
	if record["level"] != "DEBUG" {
		t.Fatalf("level = %q, want DEBUG", record["level"])
	}
	if record["msg"] != "configured" {
		t.Fatalf("msg = %q, want configured", record["msg"])
	}
}

func TestSetupWithWriterText(t *testing.T) {
	var buf bytes.Buffer
	logger := setupWithWriter("text", "info", &buf)
	logger.Info("configured", slog.String("component", "test"))

	output := buf.String()
	if !strings.Contains(output, "level=INFO") {
		t.Fatalf("output %q does not contain level=INFO", output)
	}
	if !strings.Contains(output, "msg=configured") {
		t.Fatalf("output %q does not contain msg=configured", output)
	}
}

func TestSetupSetsDefaultLogger(t *testing.T) {
	var buf bytes.Buffer
	logger := setupWithWriter("json", "info", &buf)

	if slog.Default() != logger {
		t.Fatal("slog.Default() was not set to configured logger")
	}
}
