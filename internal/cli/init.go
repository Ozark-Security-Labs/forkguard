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
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/Ozark-Security-Labs/forkguard/internal/store"
	"github.com/spf13/cobra"
)

func newInitCommand() *cobra.Command {
	var forksPath string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize ForkGuard state and load forks.yaml",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateForksPath(forksPath); err != nil {
				return err
			}
			cfg, ok := ConfigFromCommand(cmd)
			if !ok {
				return errors.New("configuration not loaded")
			}
			s, err := store.New(cmd.Context(), cfg.DBPath)
			if err != nil {
				return err
			}
			defer func() {
				if err := s.Close(); err != nil {
					slog.Error("failed to close store", "error", err)
				}
			}()
			slog.Info("initialized ForkGuard state", "db_path", cfg.DBPath, "forks", forksPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&forksPath, "forks", "", "path to forks.yaml (accepted for M2 loading)")

	return cmd
}

func validateForksPath(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("validate forks file: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("validate forks file: %s is a directory", path)
	}

	return nil
}
