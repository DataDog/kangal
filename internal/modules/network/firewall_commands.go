// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package network

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	firewallSocketfilterfwPath    = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	firewallPfctlPath             = "/sbin/pfctl"
	firewallSocketfilterfwTimeout = 30 * time.Second // BOUNDS: inventory tool
	firewallPfctlTimeout          = 30 * time.Second // BOUNDS: inventory tool
	firewallCommandWaitDelay      = 5 * time.Second  // BOUNDS
	maxFirewallToolRuns           = 4096             // BOUNDS: runs of one tool
)

// firewallCommandRunner runs one command. Tests replace it (ACQ-8 seam).
var firewallCommandRunner = runFirewallCommand

// newFirewallCommand builds a command with the fixed environment (ACQ-5).
func newFirewallCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C", "HOME=/var/empty"}
	cmd.Dir = "/"
	cmd.WaitDelay = firewallCommandWaitDelay
	return cmd
}

// runFirewallCommand runs name under a timeout. It keeps the whole stdout and
// stderr (DEC-10). The package runCommand sets no environment, directory or
// wait delay, so the module does not use it (DEC-02).
func runFirewallCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (commandResult, error) {
	commandCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := newFirewallCommand(commandCtx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	result := commandResult{stdout: stdout.Bytes(), stderr: stderr.String()}
	if err == nil {
		return result, nil
	}
	invocation := firewallCommandLine(name, args)
	errStderr := strings.TrimSpace(result.stderr)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return result, wrapCommandError(invocation, ctxErr, errStderr)
	}
	if commandErr := commandCtx.Err(); commandErr != nil {
		return result, wrapCommandError(invocation, commandErr, errStderr)
	}
	return result, wrapCommandError(invocation, err, errStderr)
}

func firewallCommandLine(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

// firewallExitCode returns the exit code of a finished command, or -1 when
// the command did not exit normally.
func firewallExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

var (
	firewallStateRE      = regexp.MustCompile(`\(State = (\d+)\)`)
	firewallBlockAllRE   = regexp.MustCompile(`(?i)block all\b.*?\b(enabled|disabled)\b`)
	firewallBuiltinRE    = regexp.MustCompile(`(?i)built-in signed software (enabled|disabled)`)
	firewallDownloadedRE = regexp.MustCompile(`(?i)downloaded signed software (enabled|disabled)`)
	firewallStealthRE    = regexp.MustCompile(`(?i)stealth mode is (on|off)`)
	firewallAppsHeaderRE = regexp.MustCompile(`^Total number of apps = (\d+)\s*$`)
	firewallAppEntryRE   = regexp.MustCompile(`^(\d+) : (.*)$`)
	firewallAppRuleRE    = regexp.MustCompile(`^\s*\((.*)\)\s*$`)
	firewallPFStatusRE   = regexp.MustCompile(`(?m)^Status:[ \t]+(\S+)(.*)$`)
	firewallPFDurationRE = regexp.MustCompile(`\bfor\s+(\d+ days \d+:\d+:\d+)`)
)

// firewallGlobalStateLabels maps the State code of --getglobalstate (EVID-08).
var firewallGlobalStateLabels = map[int]string{0: "off", 1: "on", 2: "block_all"}

// parseFirewallALF reads the output of one socketfilterfw getter. It writes
// the parsed fields to data. It returns the parse error text, or "" when the
// output has every expected value. The raw output stays on the record.
func parseFirewallALF(option, output string, data map[string]any) string {
	switch option {
	case "--getglobalstate":
		match := firewallStateRE.FindStringSubmatch(output)
		if match == nil {
			return "the output has no (State = N) text"
		}
		state, err := strconv.Atoi(match[1])
		if err != nil {
			return "the state code is not an integer: " + err.Error()
		}
		data["global_state"] = state
		if label, ok := firewallGlobalStateLabels[state]; ok {
			data["global_state_label"] = label
		}
	case "--getblockall":
		match := firewallBlockAllRE.FindStringSubmatch(output)
		if match == nil {
			return "the output has no block all setting"
		}
		data["block_all"] = strings.EqualFold(match[1], "enabled")
	case "--getallowsigned":
		var missing []string
		if match := firewallBuiltinRE.FindStringSubmatch(output); match != nil {
			data["allow_signed_builtin"] = strings.EqualFold(match[1], "enabled")
		} else {
			missing = append(missing, "built-in")
		}
		if match := firewallDownloadedRE.FindStringSubmatch(output); match != nil {
			data["allow_signed_downloaded"] = strings.EqualFold(match[1], "enabled")
		} else {
			missing = append(missing, "downloaded")
		}
		if len(missing) > 0 {
			return "the output has no allow signed setting for: " + strings.Join(missing, ", ")
		}
	case "--getstealthmode":
		match := firewallStealthRE.FindStringSubmatch(output)
		if match == nil {
			return "the output has no stealth mode setting"
		}
		data["stealth_mode"] = strings.EqualFold(match[1], "on")
	}
	return ""
}

// firewallAppEntry is one entry of the --listapps output.
type firewallAppEntry struct {
	index       int
	application string
	lines       []string
	rule        string
	hasRule     bool
	allowed     *bool
	parseError  string
}

// firewallApps is the parsed output of --listapps.
type firewallApps struct {
	reported *int
	entries  []firewallAppEntry
	unparsed []string
}

// parseFirewallApps reads the output of --listapps. Each entry has a line
// "N : <application> " and a rule line "(<rule>)". A line that matches no
// pattern goes to unparsed, and the lines after it are still read.
func parseFirewallApps(output string) firewallApps {
	var apps firewallApps
	lines := strings.Split(output, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if match := firewallAppsHeaderRE.FindStringSubmatch(line); match != nil && apps.reported == nil {
			if count, err := strconv.Atoi(match[1]); err == nil {
				apps.reported = &count
				continue
			}
		}
		match := firewallAppEntryRE.FindStringSubmatch(line)
		index := 0
		if match != nil {
			var err error
			index, err = strconv.Atoi(match[1])
			if err != nil {
				match = nil
			}
		}
		if match == nil {
			apps.unparsed = append(apps.unparsed, line)
			continue
		}
		entry := firewallAppEntry{index: index, application: strings.TrimSuffix(match[2], " "), lines: []string{line}}
		if i+1 < len(lines) {
			next := strings.TrimSuffix(lines[i+1], "\r")
			if ruleMatch := firewallAppRuleRE.FindStringSubmatch(next); ruleMatch != nil {
				i++
				entry.lines = append(entry.lines, next)
				entry.rule, entry.hasRule = ruleMatch[1], true
				// The rule stays as written. The test ignores spaces in
				// the brackets.
				switch lower := strings.ToLower(strings.TrimSpace(entry.rule)); {
				case strings.HasPrefix(lower, "allow"):
					allowed := true
					entry.allowed = &allowed
				case strings.HasPrefix(lower, "block"):
					allowed := false
					entry.allowed = &allowed
				default:
					entry.parseError = "the rule is not Allow or Block"
				}
			}
		}
		if !entry.hasRule {
			entry.parseError = "the rule line is missing"
		}
		apps.entries = append(apps.entries, entry)
	}
	return apps
}

// parsePFInfo reads the Status line of pfctl -s info. It returns the status
// token, the enabled duration text and whether the Status line exists.
func parsePFInfo(output string) (status, duration string, ok bool) {
	match := firewallPFStatusRE.FindStringSubmatch(output)
	if match == nil {
		return "", "", false
	}
	if durationMatch := firewallPFDurationRE.FindStringSubmatch(match[2]); durationMatch != nil {
		duration = durationMatch[1]
	}
	return match[1], duration, true
}

// parsePFNames returns the names of pfctl -s Tables or -v -s Anchors: one
// per non-blank line, trimmed.
func parsePFNames(output string) []string {
	var names []string
	for line := range strings.SplitSeq(output, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names
}
