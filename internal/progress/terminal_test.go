// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

package progress

import (
	"testing"
	"time"
)

func TestDAComplete(t *testing.T) {
	tests := []struct {
		answer string
		want   bool
	}{
		{"\x1b[?62;4c", true},
		{"\x1b[?62;22cj", true},                          // a byte after the answer
		{"\x1b[?62;22c\x1b[?1", false},                   // a second answer that is not complete
		{"\x1bP>|ghostty 1.2.0\x1b\\\x1b[?62;22c", true}, // the XTVERSION answer first
		{"\x1b[?62;4", false},                            // the answer is not complete yet
		{"\x1bP>|kitty(0.39.1)\x1b\\", false},
		{"\x1b[?6x2c", false},
		{"", false},
	}
	for _, test := range tests {
		if got := daComplete([]byte(test.answer)); got != test.want {
			t.Errorf("daComplete(%q) = %v, want %v", test.answer, got, test.want)
		}
	}
}

// fakeTTY gives one chunk for each read, and each read takes 100 ms.
type fakeTTY struct {
	chunks []string
	reads  int
	clock  time.Time
}

func (f *fakeTTY) read(buf []byte) (int, error) {
	f.clock = f.clock.Add(100 * time.Millisecond)
	if f.reads >= len(f.chunks) {
		f.reads++
		return 0, nil // VTIME ran out with no byte
	}
	n := copy(buf, f.chunks[f.reads])
	f.reads++
	return n, nil
}

// Over a slow link, the answers arrive after 300 ms. The reader keeps
// reading until the device attributes answer, so no answer is left for the
// shell, and the logo still shows.
func TestReadAnswerWaitsForTheDeviceAttributes(t *testing.T) {
	tty := &fakeTTY{chunks: []string{"", "", "", "\x1bP>|kitty(0.39.1)\x1b\\", "\x1b[?62;22c", "never read"}}
	answer := readAnswer(tty.read, func() time.Time { return tty.clock }, answerTimeout)
	if !daComplete(answer) {
		t.Fatalf("answer %q has no device attributes: a late answer would reach the shell", answer)
	}
	if got := imageFromAnswer(answer); got != ImageKitty {
		t.Errorf("imageFromAnswer = %v, want Kitty", got)
	}
	if tty.reads != 5 {
		t.Errorf("%d reads, want 5: the reader must stop at the device attributes", tty.reads)
	}
}

// A terminal that never answers stops the reader at the timeout.
func TestReadAnswerStopsAtTheTimeout(t *testing.T) {
	tty := &fakeTTY{}
	start := tty.clock
	readAnswer(tty.read, func() time.Time { return tty.clock }, answerTimeout)
	if waited := tty.clock.Sub(start); waited < answerTimeout || waited > answerTimeout+100*time.Millisecond {
		t.Errorf("waited %v, want about %v", waited, answerTimeout)
	}
}
