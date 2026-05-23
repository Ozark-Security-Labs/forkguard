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

package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/Ozark-Security-Labs/forkguard/internal/config"
	"github.com/Ozark-Security-Labs/forkguard/internal/logging"
	"github.com/spf13/cobra"
)

type rootOptions struct {
	configPath string
	logFormat  string
	logLevel   string
}

type configContextKey struct{}

// Execute runs the ForkGuard CLI.
func Execute() error {
	return NewRootCommand().Execute()
}

// NewRootCommand constructs the ForkGuard root command.
func NewRootCommand() *cobra.Command {
	opts := rootOptions{}
	cmd := &cobra.Command{
		Use:           "forkguard",
		Short:         "Commit-aware SCA for forked dependencies",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(cmd)
			if err != nil {
				return err
			}
			logging.Setup(cfg.LogFormat, cfg.LogLevel)
			cmd.SetContext(context.WithValue(cmd.Context(), configContextKey{}, cfg))
			return nil
		},
	}

	cmd.PersistentFlags().StringVar(&opts.configPath, "config", "", "path to a ForkGuard config file")
	cmd.PersistentFlags().StringVar(&opts.logFormat, "log-format", config.DefaultLogFormat, "log output format (json or text)")
	cmd.PersistentFlags().StringVar(&opts.logLevel, "log-level", config.DefaultLogLevel, "log level (debug, info, warn, or error)")

	_ = cmd.RegisterFlagCompletionFunc("log-format", completionFor("json", "text"))
	_ = cmd.RegisterFlagCompletionFunc("log-level", completionFor("debug", "info", "warn", "error"))

	cmd.AddCommand(
		newInitCommand(),
		newIngestCommand(),
		newScanCommand(),
		newReportCommand(),
		newVersionCommand(),
	)

	return cmd
}

// ConfigFromCommand returns the loaded ForkGuard configuration for a command.
func ConfigFromCommand(cmd *cobra.Command) (*config.Config, bool) {
	cfg, ok := cmd.Context().Value(configContextKey{}).(*config.Config)
	return cfg, ok
}

func completionFor(values ...string) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return values, cobra.ShellCompDirectiveNoFileComp
	}
}

func writeLine(w io.Writer, msg string) error {
	_, err := fmt.Fprintln(w, msg)
	return err
}
