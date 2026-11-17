// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/DataDog/kangal/internal/types"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

type contextKey string

const (
	keyOpts contextKey = "kangal_opts"
)

// Opts holds global CLI options parsed from flags.
type Opts struct {
	OutPath       string
	TCPAddr       string
	Modules       []string
	CollectionID  string
	Concurrency   int
	Verbose       bool
	NoCompression bool
	NoArchive     bool
	// SplitSize is the --split-size value in bytes; 0 means one archive file.
	SplitSize int64
	// S3Upload is --s3-upload: upload the output file to S3PutURL.
	S3Upload bool
	// S3PutURL is the presigned S3 PUT URL from KANGAL_S3_PUT_URL. It is a
	// credential; never log it.
	S3PutURL  string
	KeepLocal bool
}

// s3PutURLEnv carries the presigned PUT URL. Kangal takes the URL only from
// the environment, never from a flag, so it is not in the process arguments.
const s3PutURLEnv = "KANGAL_S3_PUT_URL"

// takeS3PutURL returns KANGAL_S3_PUT_URL and removes it from the process
// environment, so commands that Kangal starts (ps, log, sqlite3) do not
// inherit the credential.
func takeS3PutURL() string {
	url := os.Getenv(s3PutURLEnv)
	_ = os.Unsetenv(s3PutURLEnv)
	return url
}

// FromContext returns CLI options from context.
func FromContext(ctx context.Context) Opts {
	v := ctx.Value(keyOpts)
	if v == nil {
		return Opts{}
	}
	if o, ok := v.(Opts); ok {
		return o
	}
	return Opts{}
}

var rootCmd = &cobra.Command{
	Use:   "kangal",
	Short: "Kangal - macOS forensics",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Logging setup
		verbose, _ := cmd.Flags().GetBool("verbose")
		lvl := zerolog.InfoLevel
		if verbose {
			lvl = zerolog.DebugLevel
		}
		zerolog.SetGlobalLevel(lvl)
		zerolog.TimeFieldFormat = time.RFC3339
		log.Logger = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}).
			With().Timestamp().Str("tool", "kangal").Str("tool_version", types.Version).Logger().Level(lvl)

		if runtime.GOOS != "darwin" {
			log.Warn().Str("goos", runtime.GOOS).Msg("Kangal targets macOS; functionality is limited on non-darwin")
		}

		// Collect global options
		outPath, _ := cmd.Flags().GetString("out")
		tcpFlag, _ := cmd.Flags().GetString("tcp")
		tcpAddr, err := resolveTCPAddr(tcpFlag)
		if err != nil {
			return err
		}
		modulesStr, _ := cmd.Flags().GetString("modules")
		collectionID, _ := cmd.Flags().GetString("collection-id")
		concurrency, _ := cmd.Flags().GetInt("concurrency")
		verboseFlag, _ := cmd.Flags().GetBool("verbose")
		noCompression, _ := cmd.Flags().GetBool("no-compression")
		noArchive, _ := cmd.Flags().GetBool("no-archive")
		splitSizeFlag, _ := cmd.Flags().GetString("split-size")
		s3Upload, _ := cmd.Flags().GetBool("s3-upload")
		s3PutURL := takeS3PutURL()
		keepLocal, _ := cmd.Flags().GetBool("keep-local")
		var splitSize int64
		if splitSizeFlag != "" {
			splitSize, err = parseByteSize(splitSizeFlag)
			if err != nil {
				return fmt.Errorf("--split-size: %w", err)
			}
		}

		opts := Opts{
			OutPath:       outPath,
			TCPAddr:       tcpAddr,
			Modules:       nil,
			CollectionID:  collectionID,
			Concurrency:   concurrency,
			Verbose:       verboseFlag,
			NoCompression: noCompression,
			NoArchive:     noArchive,
			SplitSize:     splitSize,
			S3Upload:      s3Upload,
			S3PutURL:      s3PutURL,
			KeepLocal:     keepLocal,
		}
		if modulesStr != "" {
			parts := strings.Split(modulesStr, ",")
			for i := range parts {
				parts[i] = strings.TrimSpace(parts[i])
			}
			opts.Modules = parts
		}

		ctx := context.WithValue(cmd.Context(), keyOpts, opts)
		cmd.SetContext(ctx)
		// Only a record-writing collect run competes with a profile for an
		// output file; TCP streaming and the other commands do not.
		collectsToFile := cmd.Name() == collectCmd.Name() && opts.TCPAddr == ""
		return startProfiling(collectsToFile, opts.OutPath)
	},
}

// resolveTCPAddr turns the --tcp flag into a dial address. Kangal always dials
// localhost, so the flag carries only the port (host:port is accepted for
// back-compat and the host part is discarded). An empty flag selects file
// output; a flag that carries no port is rejected here rather than silently
// downgrading a requested stream to file output.
func resolveTCPAddr(flag string) (string, error) {
	if flag == "" {
		return "", nil
	}
	port := flag
	if idx := strings.LastIndex(port, ":"); idx != -1 {
		port = port[idx+1:]
	}
	port = strings.TrimSpace(port)
	if port == "" {
		return "", fmt.Errorf("--tcp %q does not contain a port", flag)
	}
	return "127.0.0.1:" + port, nil
}

// Execute runs the CLI.
func Execute() (err error) {
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	// Disable autogenerated 'completion' subcommand
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "increase log verbosity")

	defer func() {
		profileErr := stopProfiling()
		commandErr := err
		err = redactURLQueries(errors.Join(commandErr, profileErr))
		if shouldLogExecutionError(commandErr, profileErr) {
			log.Error().Err(err).Msg("command failed")
		}
	}()

	// Subcommands added in their files' init()
	return rootCmd.Execute()
}

// urlQueryPattern matches the query string of an http or https URL.
var urlQueryPattern = regexp.MustCompile(`(?i)(https?://[^\s?#"]+)\?[^\s"]*`)

// redactURLQueries removes URL query strings from err's message. Flag parse
// errors quote the argument, and a presigned URL carries its signature in
// the query string. err is returned unchanged when it contains no URL query.
func redactURLQueries(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	redacted := urlQueryPattern.ReplaceAllString(msg, "$1?<redacted>")
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}

func shouldLogExecutionError(commandErr, profileErr error) bool {
	return profileErr != nil || commandErr != nil && !errors.Is(commandErr, context.Canceled)
}
