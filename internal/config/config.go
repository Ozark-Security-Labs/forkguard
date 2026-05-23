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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	// DefaultDBPath is the default ForkGuard SQLite database location.
	DefaultDBPath = "~/.forkguard/state.db"
	// DefaultCacheDir is the default ForkGuard cache directory.
	DefaultCacheDir = "~/.forkguard/cache"
	// DefaultConfigPath is the default ForkGuard YAML configuration path.
	DefaultConfigPath = "~/.forkguard/config.yaml"
	// DefaultLogFormat is the default structured log format.
	DefaultLogFormat = "json"
	// DefaultLogLevel is the default structured log level.
	DefaultLogLevel = "info"
)

// Config contains ForkGuard runtime configuration.
type Config struct {
	DBPath      string
	CacheDir    string
	GitHubToken string
	LogFormat   string
	LogLevel    string
}

// Load reads ForkGuard configuration from defaults, an optional YAML file,
// environment variables, and changed CLI flags, in increasing precedence.
func Load(cmd *cobra.Command) (*Config, error) {
	v := viper.New()
	v.SetConfigType("yaml")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))

	setDefaults(v)
	bindEnv(v)

	configPath, explicitConfig, err := configPathFromCommand(cmd)
	if err != nil {
		return nil, err
	}
	if err := readConfigFile(v, configPath, explicitConfig); err != nil {
		return nil, err
	}

	cfg := &Config{
		DBPath:      v.GetString("db_path"),
		CacheDir:    v.GetString("cache_dir"),
		GitHubToken: v.GetString("github_token"),
		LogFormat:   v.GetString("log_format"),
		LogLevel:    v.GetString("log_level"),
	}

	applyChangedStringFlag(cmd, "log-format", &cfg.LogFormat)
	applyChangedStringFlag(cmd, "log-level", &cfg.LogLevel)

	cfg.DBPath, err = ExpandPath(cfg.DBPath)
	if err != nil {
		return nil, fmt.Errorf("expand db path: %w", err)
	}
	cfg.CacheDir, err = ExpandPath(cfg.CacheDir)
	if err != nil {
		return nil, fmt.Errorf("expand cache dir: %w", err)
	}

	return cfg, nil
}

// ExpandPath expands a leading tilde to the current user's home directory.
func ExpandPath(path string) (string, error) {
	if path == "" || path[0] != '~' {
		return path, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if path == "~" {
		return home, nil
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		return filepath.Join(home, path[2:]), nil
	}

	return "", fmt.Errorf("unsupported home-relative path %q", path)
}

func setDefaults(v *viper.Viper) {
	v.SetDefault("db_path", DefaultDBPath)
	v.SetDefault("cache_dir", DefaultCacheDir)
	v.SetDefault("github_token", "")
	v.SetDefault("log_format", DefaultLogFormat)
	v.SetDefault("log_level", DefaultLogLevel)
}

func bindEnv(v *viper.Viper) {
	_ = v.BindEnv("db_path", "FORKGUARD_DB_PATH")
	_ = v.BindEnv("cache_dir", "FORKGUARD_CACHE_DIR")
	_ = v.BindEnv("github_token", "GITHUB_TOKEN")
	_ = v.BindEnv("log_format", "FORKGUARD_LOG_FORMAT")
	_ = v.BindEnv("log_level", "FORKGUARD_LOG_LEVEL")
}

func readConfigFile(v *viper.Viper, path string, explicit bool) error {
	expanded, err := ExpandPath(path)
	if err != nil {
		return err
	}
	v.SetConfigFile(expanded)
	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !explicit && errors.As(err, &notFound) {
			return nil
		}
		if !explicit && os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read config file %q: %w", expanded, err)
	}

	return nil
}

func configPathFromCommand(cmd *cobra.Command) (string, bool, error) {
	flag := findFlag(cmd, "config")
	if flag == nil {
		return DefaultConfigPath, false, nil
	}
	value := flag.Value.String()
	if value == "" {
		return DefaultConfigPath, false, nil
	}

	return value, flag.Changed, nil
}

func applyChangedStringFlag(cmd *cobra.Command, name string, target *string) {
	flag := findFlag(cmd, name)
	if flag != nil && flag.Changed {
		*target = flag.Value.String()
	}
}

func findFlag(cmd *cobra.Command, name string) *pflag.Flag {
	for current := cmd; current != nil; current = current.Parent() {
		if flag := current.Flags().Lookup(name); flag != nil {
			return flag
		}
		if flag := current.PersistentFlags().Lookup(name); flag != nil {
			return flag
		}
		if flag := current.InheritedFlags().Lookup(name); flag != nil {
			return flag
		}
	}

	return nil
}
