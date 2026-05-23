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

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestLoadDefaults(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	cmd := testCommand(t)
	cfg, err := Load(cmd)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	wantDBPath := filepath.Join(os.Getenv("HOME"), ".forkguard", "state.db")
	if cfg.DBPath != wantDBPath {
		t.Fatalf("DBPath = %q, want %q", cfg.DBPath, wantDBPath)
	}
	if cfg.CacheDir != filepath.Join(os.Getenv("HOME"), ".forkguard", "cache") {
		t.Fatalf("CacheDir = %q", cfg.CacheDir)
	}
	if cfg.LogFormat != DefaultLogFormat {
		t.Fatalf("LogFormat = %q, want %q", cfg.LogFormat, DefaultLogFormat)
	}
	if cfg.LogLevel != DefaultLogLevel {
		t.Fatalf("LogLevel = %q, want %q", cfg.LogLevel, DefaultLogLevel)
	}
}

func TestLoadFromConfigFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, configPath, `db_path: ~/from-config/state.db
cache_dir: ~/from-config/cache
github_token: config-token
log_format: text
log_level: debug
`)

	cmd := testCommand(t, "--config", configPath)
	cfg, err := Load(cmd)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.DBPath != filepath.Join(home, "from-config", "state.db") {
		t.Fatalf("DBPath = %q", cfg.DBPath)
	}
	if cfg.CacheDir != filepath.Join(home, "from-config", "cache") {
		t.Fatalf("CacheDir = %q", cfg.CacheDir)
	}
	if cfg.GitHubToken != "config-token" {
		t.Fatalf("GitHubToken = %q", cfg.GitHubToken)
	}
	if cfg.LogFormat != "text" {
		t.Fatalf("LogFormat = %q", cfg.LogFormat)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q", cfg.LogLevel)
	}
}

func TestLoadEnvOverridesConfigFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, configPath, `db_path: /config/state.db
cache_dir: /config/cache
github_token: config-token
log_format: text
log_level: debug
`)
	t.Setenv("FORKGUARD_DB_PATH", "/env/state.db")
	t.Setenv("FORKGUARD_CACHE_DIR", "/env/cache")
	t.Setenv("GITHUB_TOKEN", "env-token")
	t.Setenv("FORKGUARD_LOG_FORMAT", "json")
	t.Setenv("FORKGUARD_LOG_LEVEL", "warn")

	cmd := testCommand(t, "--config", configPath)
	cfg, err := Load(cmd)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.DBPath != "/env/state.db" {
		t.Fatalf("DBPath = %q", cfg.DBPath)
	}
	if cfg.CacheDir != "/env/cache" {
		t.Fatalf("CacheDir = %q", cfg.CacheDir)
	}
	if cfg.GitHubToken != "env-token" {
		t.Fatalf("GitHubToken = %q", cfg.GitHubToken)
	}
	if cfg.LogFormat != "json" {
		t.Fatalf("LogFormat = %q", cfg.LogFormat)
	}
	if cfg.LogLevel != "warn" {
		t.Fatalf("LogLevel = %q", cfg.LogLevel)
	}
}

func TestLoadFlagsOverrideEnvAndConfigFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, configPath, `log_format: text
log_level: debug
`)
	t.Setenv("FORKGUARD_LOG_FORMAT", "text")
	t.Setenv("FORKGUARD_LOG_LEVEL", "warn")

	cmd := testCommand(t, "--config", configPath, "--log-format", "json", "--log-level", "error")
	cfg, err := Load(cmd)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.LogFormat != "json" {
		t.Fatalf("LogFormat = %q", cfg.LogFormat)
	}
	if cfg.LogLevel != "error" {
		t.Fatalf("LogLevel = %q", cfg.LogLevel)
	}
}

func TestExpandPathRejectsOtherUsers(t *testing.T) {
	if _, err := ExpandPath("~other/.forkguard/state.db"); err == nil {
		t.Fatal("ExpandPath() error = nil, want error")
	}
}

func testCommand(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{Use: "forkguard", Run: func(*cobra.Command, []string) {}}
	cmd.PersistentFlags().String("config", "", "path to a ForkGuard config file")
	cmd.PersistentFlags().String("log-format", DefaultLogFormat, "log output format")
	cmd.PersistentFlags().String("log-level", DefaultLogLevel, "log level")
	cmd.SetArgs(args)
	cmd.SetOut(os.Stderr)
	cmd.SetErr(os.Stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}

	return cmd
}

func writeFile(t *testing.T, path string, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}
