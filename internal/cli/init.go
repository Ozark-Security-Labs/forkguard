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
	"log/slog"

	"github.com/Ozark-Security-Labs/forkguard/internal/store"
	"github.com/spf13/cobra"
)

func newInitCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize ForkGuard state and load forks.yaml",
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			slog.Info("initialized ForkGuard state", "db_path", cfg.DBPath)
			return nil
		},
	}
}
