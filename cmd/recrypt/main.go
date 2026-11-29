// Command recrypt re-encrypts field ciphertext and/or backfills versioned blind indexes.
//
// Storage is injected by the caller via the Store interface when embedded; this
// CLI demonstrates dry-run / batch / resume flags against a stdin JSONL feed:
//
//	{"id":"1","ciphertext":"v1:...","blind_normalized":"user@example.com"}
//
// Usage:
//
//	recrypt -dry-run -batch 100 -cursor '' < rows.jsonl
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

type row struct {
	ID               string `json:"id"`
	Ciphertext       string `json:"ciphertext"`
	BlindNormalized  string `json:"blind_normalized"`
	BlindIndex       string `json:"blind_index,omitempty"`
}

func main() {
	dryRun := flag.Bool("dry-run", false, "do not write; print planned updates")
	batch := flag.Int("batch", 100, "max rows to process in this invocation")
	cursor := flag.String("cursor", "", "resume after this id (exclusive)")
	flag.Parse()

	sc := bufio.NewScanner(os.Stdin)
	processed := 0
	skipped := 0
	lastID := *cursor
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var r row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			fmt.Fprintf(os.Stderr, "skip bad json: %v\n", err)
			continue
		}
		if *cursor != "" && r.ID <= *cursor {
			skipped++
			continue
		}
		if processed >= *batch {
			fmt.Printf("progress cursor=%s processed=%d skipped=%d (batch full)\n", lastID, processed, skipped)
			return
		}
		if *dryRun {
			fmt.Printf("dry-run id=%s would_recrypt ciphertext_len=%d blind=%q\n",
				r.ID, len(r.Ciphertext), r.BlindNormalized)
		} else {
			fmt.Printf("recrypt id=%s (caller must inject Cipher/BlindIndexer Store)\n", r.ID)
		}
		lastID = r.ID
		processed++
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "stdin: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("done cursor=%s processed=%d skipped=%d\n", lastID, processed, skipped)
}
