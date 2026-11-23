// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

// Package recordcap keeps one streamed record under the encoded-size guard.
// The tcc_grants and sudo_history modules share it: both can emit records
// with very large raw values, and every retained cut keeps the complete
// length and SHA-256 of the original value.
package recordcap

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/DataDog/kangal/internal/types"
)

const (
	// MaxEncodedBytes is the encoded-size guard for one record, below the
	// 1 MiB streamed-record limit.
	MaxEncodedBytes = 920 << 10

	// PreviewBytes bounds a value that the record-size guard cuts, and the
	// envelope Username and SourcePath.
	PreviewBytes = 4096

	// DigestBytes is the encoded size reserved for one in-place cell
	// digest; a cell at or below it is never digested.
	DigestBytes = 256
)

// Preview bounds one string to PreviewBytes on a rune boundary
// and reports whether it was cut.
func Preview(s string) (string, bool) {
	if len(s) <= PreviewBytes {
		return s, false
	}
	n := PreviewBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

// Cap keeps a record's encoded size at or below
// MaxEncodedBytes, under the 1 MiB streamed-record limit even
// after JSON escaping. Over the guard, the largest string and string-list
// values (top-level and in the named nested maps) are replaced by a bounded
// preview, largest first, until the record fits; each capped value's
// complete length and SHA-256 are recorded under size_capped_fields and the
// record is marked evidence_partial. When those entries do not fit, a named
// nested map keeps only a count (values_capped). The envelope Username and
// SourcePath are bounded first, at any record size, to their 4 KiB preview
// with the same length and digest under envelope_username /
// envelope_source_path.
func Cap(rec *types.Record, nested ...string) {
	encodedSize := func() int {
		b, err := rec.JSONLine()
		if err != nil {
			// An unencodable record cannot be sized; the writer surfaces
			// the marshal error.
			return -1
		}
		return len(b)
	}
	// Envelope stage first: Username and SourcePath sit outside rec.Data, so
	// no data stage can shrink them, and a record whose envelope and data are
	// both oversized must end under the guard. Bounding them before the
	// data stages also lets those stages size against the final envelope.
	// Entries the record already has (the status record's source_errors)
	// are kept.
	capped, _ := rec.Data["size_capped_fields"].(map[string]any)
	if capped == nil {
		capped = map[string]any{}
	}
	for _, field := range []struct {
		key string
		ptr *string
	}{{"envelope_username", &rec.Username}, {"envelope_source_path", &rec.SourcePath}} {
		if preview, cut := Preview(*field.ptr); cut {
			sum := sha256.Sum256([]byte(*field.ptr))
			capped[field.key] = map[string]any{"length": len(*field.ptr), "sha256": hex.EncodeToString(sum[:])}
			*field.ptr = preview
			if rec.Data == nil {
				rec.Data = map[string]any{}
			}
			rec.Data["size_capped_fields"] = capped
			rec.Data["evidence_partial"] = true
		}
	}
	n := encodedSize()
	if n <= MaxEncodedBytes {
		return
	}
	type slot struct {
		m    map[string]any
		key  string
		name string
		size int
	}
	var slots []slot
	collect := func(m map[string]any, prefix string) {
		for k, v := range m {
			switch value := v.(type) {
			case string:
				if len(value) > PreviewBytes {
					slots = append(slots, slot{m: m, key: k, name: prefix + k, size: len(value)})
				}
			case []string:
				if size := len(strings.Join(value, "\n")); size > PreviewBytes {
					slots = append(slots, slot{m: m, key: k, name: prefix + k, size: size})
				}
			case []map[string]any:
				if b, err := json.Marshal(value); err == nil && len(b) > PreviewBytes {
					slots = append(slots, slot{m: m, key: k, name: prefix + k, size: len(b)})
				}
			}
		}
	}
	collect(rec.Data, "")
	for _, key := range nested {
		if m, ok := rec.Data[key].(map[string]any); ok {
			collect(m, key+".")
		}
	}
	slices.SortFunc(slots, func(a, b slot) int {
		return cmp.Or(cmp.Compare(b.size, a.size), strings.Compare(a.name, b.name))
	})
	// A running estimate, as in the cell stage below: each cut subtracts the
	// bytes it saved, and the record is encoded again only once the estimate
	// is under the guard. json.Marshal escapes HTML and the record encoding
	// does not, so the estimate never exceeds the real size.
	encodedLen := func(v any) int {
		b, _ := json.Marshal(v)
		return len(b)
	}
	estimate := n
	for _, s := range slots {
		before := encodedLen(s.m[s.key])
		switch value := s.m[s.key].(type) {
		case string:
			sum := sha256.Sum256([]byte(value))
			s.m[s.key], _ = Preview(value)
			capped[s.name] = map[string]any{"length": len(value), "sha256": hex.EncodeToString(sum[:])}
		case []string:
			// A list keeps its leading items within the preview budget; the
			// digest covers the complete newline-joined list.
			joined := strings.Join(value, "\n")
			sum := sha256.Sum256([]byte(joined))
			kept, used := []string{}, 0
			for _, item := range value {
				if used+len(item) > PreviewBytes {
					break
				}
				kept = append(kept, item)
				used += len(item)
			}
			s.m[s.key] = kept
			capped[s.name] = map[string]any{"length": len(joined), "items": len(value), "sha256": hex.EncodeToString(sum[:])}
		case []map[string]any:
			// A list of entries keeps its leading entries within the
			// preview budget; the digest covers the complete JSON list.
			encoded, _ := json.Marshal(value)
			sum := sha256.Sum256(encoded)
			kept, used := []map[string]any{}, 0
			for _, item := range value {
				b, _ := json.Marshal(item)
				if used+len(b) > PreviewBytes {
					break
				}
				kept = append(kept, item)
				used += len(b)
			}
			s.m[s.key] = kept
			capped[s.name] = map[string]any{"encoded_length": len(encoded), "items": len(value), "encoded_sha256": hex.EncodeToString(sum[:])}
		}
		rec.Data["size_capped_fields"] = capped
		rec.Data["evidence_partial"] = true
		if estimate -= before - encodedLen(s.m[s.key]); estimate <= MaxEncodedBytes {
			if n = encodedSize(); n <= MaxEncodedBytes {
				break
			}
			estimate = n
		}
	}
	// containerCap is the size_capped_fields entry of one named nested map;
	// each stage adds its own keys to it.
	containerCap := func(key string) map[string]any {
		entry, _ := capped[key].(map[string]any)
		if entry == nil {
			entry = map[string]any{}
			capped[key] = entry
		}
		return entry
	}
	// n is stale only when the estimate stayed over the guard, so the record
	// is over it too.
	if n > MaxEncodedBytes {
		// The per-key entries do not fit (hundreds of cut values under long
		// column names): each named nested map keeps only a count of its cut
		// values, as cells_omitted does.
		for _, key := range nested {
			count := 0
			for name := range capped {
				if strings.HasPrefix(name, key+".") {
					delete(capped, name)
					count++
				}
			}
			if count > 0 {
				containerCap(key)["values_capped"] = count
			}
		}
		n = encodedSize()
	}
	if n > MaxEncodedBytes {
		// Cells are bounded when read, so a record still over the guard
		// holds many cells: the largest cells of the named nested maps are
		// digested in place, largest first, so small identity columns
		// survive. Only the per-map count goes to size_capped_fields, never
		// the cell names.
		type cell struct {
			m       map[string]any
			mapKey  string
			key     string
			encoded []byte
		}
		var cells []cell
		for _, mapKey := range nested {
			if m, ok := rec.Data[mapKey].(map[string]any); ok {
				for key, value := range m {
					if b, err := json.Marshal(value); err == nil {
						cells = append(cells, cell{m: m, mapKey: mapKey, key: key, encoded: b})
					}
				}
			}
		}
		slices.SortFunc(cells, func(a, b cell) int {
			return cmp.Or(cmp.Compare(len(b.encoded), len(a.encoded)), strings.Compare(a.key, b.key))
		})
		omitted := map[string]int{}
		estimate := n
		for _, c := range cells {
			if len(c.encoded) <= DigestBytes {
				break
			}
			sum := sha256.Sum256(c.encoded)
			digest := map[string]any{"omitted_for_size": true, "encoded_length": len(c.encoded), "encoded_sha256": hex.EncodeToString(sum[:])}
			// length and sha256 keep their meaning everywhere in the
			// module: the complete original content, as the reader
			// recorded it for a bounded text or blob cell.
			switch value := c.m[c.key].(type) {
			case map[string]any:
				for _, field := range []string{"length", "sha256", "truncated"} {
					if v, ok := value[field]; ok {
						digest[field] = v
					}
				}
			case string:
				raw := sha256.Sum256([]byte(value))
				digest["length"], digest["sha256"] = len(value), hex.EncodeToString(raw[:])
			}
			c.m[c.key] = digest
			omitted[c.mapKey]++
			containerCap(c.mapKey)["cells_omitted"] = omitted[c.mapKey]
			rec.Data["size_capped_fields"] = capped
			rec.Data["evidence_partial"] = true
			if estimate -= len(c.encoded) - DigestBytes; estimate <= MaxEncodedBytes {
				if n = encodedSize(); n <= MaxEncodedBytes {
					break
				}
				estimate = n
			}
		}
		n = encodedSize()
	}
	if n > MaxEncodedBytes {
		// Only the key mass is left (hundreds of long column names): the
		// named nested maps, largest first, are replaced by a summary of
		// their keys, with the encoded length and digest recorded.
		type mapSlot struct {
			key     string
			encoded []byte
		}
		var mapSlots []mapSlot
		for _, key := range nested {
			if m, ok := rec.Data[key].(map[string]any); ok {
				if b, err := json.Marshal(m); err == nil {
					mapSlots = append(mapSlots, mapSlot{key: key, encoded: b})
				}
			}
		}
		slices.SortFunc(mapSlots, func(a, b mapSlot) int { return cmp.Compare(len(b.encoded), len(a.encoded)) })
		for _, ms := range mapSlots {
			m, _ := rec.Data[ms.key].(map[string]any)
			names := slices.Sorted(maps.Keys(m))
			kept, used := []string{}, 0
			for _, name := range names {
				if used+len(name) > PreviewBytes {
					break
				}
				kept = append(kept, name)
				used += len(name)
			}
			sum := sha256.Sum256(ms.encoded)
			rec.Data[ms.key] = map[string]any{"omitted_for_size": true, "key_count": len(m), "keys": kept}
			entry := containerCap(ms.key)
			entry["length"], entry["sha256"] = len(ms.encoded), hex.EncodeToString(sum[:])
			rec.Data["size_capped_fields"] = capped
			rec.Data["evidence_partial"] = true
			if n = encodedSize(); n <= MaxEncodedBytes {
				break
			}
		}
	}
	log.Debug().Int("encoded_bytes", n).Int("cap_bytes", MaxEncodedBytes).Int("capped_fields", len(capped)).
		Msg("a record exceeded the encoded-size guard, so the module capped large values")
}
