// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	// Progress is --progress: show live progress on stderr, with the logo
	// when the terminal can draw images.
	Progress bool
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
	Short: "Kangal collects forensic artifacts from macOS hosts as JSON records",
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Logging setup. collect writes each log line to its output
		// (debugLog). -v also prints Debug lines on stderr.
		verbose, _ := cmd.Flags().GetBool("verbose")
		activeDebugLog = nil
		if cmd.Name() == collectCmd.Name() {
			activeDebugLog = newDebugLog()
		}
		installLogger(os.Stderr, verbose, activeDebugLog)

		if runtime.GOOS != "darwin" {
			log.Debug().Str("goos", runtime.GOOS).Msg("Kangal targets macOS; functionality is limited on non-darwin")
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
		showProgress, _ := cmd.Flags().GetBool("progress")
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
			Progress:      showProgress,
		}
		// An explicitly empty -m keeps one empty item, so the name check stops
		// the run instead of writing a failed collection.
		if modulesStr != "" || cmd.Flags().Changed("modules") {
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

// activeDebugLog is the debug log of the collect command, set before the
// command runs. It is nil for other commands.
var activeDebugLog *debugLog

// installLogger sets the global level to Debug and the time format to RFC
// 3339 with nanoseconds, then installs the Kangal logger as log.Logger. debug
// can be nil.
func installLogger(console io.Writer, verbose bool, debug *debugLog, extra ...io.Writer) {
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	zerolog.TimeFieldFormat = time.RFC3339Nano
	// sink stays an untyped nil without a debug log or an extra writer: a
	// nil *debugLog in an io.Writer is not nil, and every log line would
	// then panic.
	var sinks []io.Writer
	if debug != nil {
		sinks = append(sinks, debug)
	}
	sinks = append(sinks, extra...)
	var sink io.Writer
	switch len(sinks) {
	case 0:
	case 1:
		sink = sinks[0]
	default:
		sink = zerolog.MultiLevelWriter(sinks...)
	}
	log.Logger = newLogger(console, verbose, sink)
}

// compactConsole is a console that wants short log lines: no time, no
// colour, and no collection_id, tool or tool_version fields.
type compactConsole interface{ CompactLog() bool }

// newLogger returns the Kangal logger. The console shows Debug lines with
// verbose, and Info and above without it. When sink is not nil, it gets every
// line as JSON. installLogger sets the global level and time format that the
// logger needs.
func newLogger(console io.Writer, verbose bool, sink io.Writer) zerolog.Logger {
	consoleLevel := zerolog.InfoLevel
	if verbose {
		consoleLevel = zerolog.DebugLevel
	}
	consoleWriter := zerolog.ConsoleWriter{Out: console, TimeFormat: time.RFC3339}
	if c, ok := console.(compactConsole); ok && c.CompactLog() {
		// The progress display shows a few short lines; the debug log keeps
		// every field.
		consoleWriter.NoColor = true
		consoleWriter.PartsExclude = []string{zerolog.TimestampFieldName}
		consoleWriter.FieldsExclude = []string{"collection_id", "tool", "tool_version"}
	}
	writers := []io.Writer{&zerolog.FilteredLevelWriter{
		Writer: zerolog.LevelWriterAdapter{Writer: consoleWriter},
		Level:  consoleLevel,
	}}
	if sink != nil {
		writers = append(writers, sink)
	}
	return zerolog.New(zerolog.MultiLevelWriter(writers...)).
		With().Timestamp().Str("tool", "kangal").Str("tool_version", types.Version).Logger()
}

func init() {
	// Root help lists the commands in this order (order of use); cobra adds
	// its help command last.
	cobra.EnableCommandSorting = false
	rootCmd.AddCommand(collectCmd, showCmd, listCmd, versionCmd)
	// collect always writes debug logs to its output; -v also prints them.
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "also print debug logs on stderr")
	wrapUsageTemplate(rootCmd)
}

// Execute runs the CLI.
func Execute() (err error) {
	rootCmd.SilenceUsage = true
	rootCmd.SilenceErrors = true
	// Disable autogenerated 'completion' subcommand
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.InitDefaultHelpCmd()
	setHelpFlagText(rootCmd)

	// main logs the returned error once; Execute does not log it.
	defer func() {
		err = redactURLQueries(errors.Join(err, stopProfiling()))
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
