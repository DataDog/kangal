// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package main

import (
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/cli"
)

func init() {
	// Default logger for the paths where PersistentPreRunE does not run:
	// flag, argument and unknown-command errors, and --help.
	// PersistentPreRunE replaces this logger when a command runs.
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	zerolog.TimeFieldFormat = time.RFC3339
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}).Level(zerolog.InfoLevel)
}

func main() {
	if err := cli.Execute(); err != nil {
		log.Error().Err(err).Msg("kangal failed")
		os.Exit(1)
	}
}
