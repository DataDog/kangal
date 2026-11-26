// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package collection

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// entryFlagsTestRecord builds one EntryFlags record for name with flags,
// padded to eight bytes.
func entryFlagsTestRecord(name string, flags uint32) []byte {
	length := entryFlagsFixedBytes + len(name) + 1
	length += (8 - length%8) % 8
	record := make([]byte, length)
	binary.LittleEndian.PutUint32(record[0:], uint32(length))
	binary.LittleEndian.PutUint32(record[entryFlagsReturnedOffset:], unix.ATTR_CMN_RETURNED_ATTRS|unix.ATTR_CMN_NAME|unix.ATTR_CMN_FLAGS)
	binary.LittleEndian.PutUint32(record[entryFlagsNameOffset:], uint32(entryFlagsFixedBytes-entryFlagsNameOffset))
	binary.LittleEndian.PutUint32(record[entryFlagsNameOffset+4:], uint32(len(name)+1))
	binary.LittleEndian.PutUint32(record[entryFlagsFlagsOffset:], flags)
	copy(record[entryFlagsFixedBytes:], name)
	return record
}

// entryFlagsFromBulk frames records with the checks of the walker.
func TestEntryFlagsFromBulkFraming(t *testing.T) {
	buffer := append(entryFlagsTestRecord("other", 0), entryFlagsTestRecord("vault", UFDataVault)...)
	flags, found, err := entryFlagsFromBulk(buffer, 2, "vault")
	if err != nil || !found || flags != UFDataVault {
		t.Fatalf("entryFlagsFromBulk = %#x, %v, %v; want the UF_DATAVAULT flag", flags, found, err)
	}
	if _, found, err := entryFlagsFromBulk(buffer, 2, "missing"); err != nil || found {
		t.Fatalf("entryFlagsFromBulk(missing) = %v, %v; want not found", found, err)
	}
	misaligned := entryFlagsTestRecord("vault", UFDataVault)
	binary.LittleEndian.PutUint32(misaligned, uint32(len(misaligned)-4))
	if _, _, err := entryFlagsFromBulk(misaligned, 1, "vault"); err == nil || !strings.Contains(err.Error(), "eight-byte aligned") {
		t.Fatalf("misaligned record error = %v, want the alignment check", err)
	}
	// A name reference into the fixed data is not the entry.
	overlap := entryFlagsTestRecord("vault", UFDataVault)
	binary.LittleEndian.PutUint32(overlap[entryFlagsNameOffset:], 4)
	if _, found, err := entryFlagsFromBulk(overlap, 1, "vault"); err != nil || found {
		t.Fatalf("name in the fixed data = %v, %v; want not found", found, err)
	}
}

func TestEntryFlagsReadsTheParentListing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "entry")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	// UF_NODUMP (0x1) is a flag that a user can set.
	if err := syscall.Chflags(path, 0x1); err != nil {
		t.Fatal(err)
	}
	flags, err := EntryFlags(t.Context(), path)
	if err != nil || flags != 0x1 {
		t.Fatalf("EntryFlags = %#x, %v; want 0x1", flags, err)
	}
	if _, err := EntryFlags(t.Context(), filepath.Join(dir, "missing")); err == nil {
		t.Fatal("EntryFlags(missing) error = nil, want not listed")
	}
	stopErr := errors.New("stop")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(stopErr)
	if _, err := EntryFlags(ctx, path); !errors.Is(err, stopErr) {
		t.Fatalf("EntryFlags(cancelled) error = %v, want the cause", err)
	}
}
