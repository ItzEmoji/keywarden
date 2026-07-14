// fakerbw emulates the subset of the rbw CLI keywarden uses. It shares the
// item-file state directory ($FAKE_BW_DIR) with fakebw so hybrid
// write-via-bw / read-via-rbw flows can be tested end to end.
// FAKE_RBW_LOCKED=1 makes `unlocked` fail; FAKE_RBW_UNLOCK_FAILS=1 makes
// `unlock` fail. Items stored as pending-*.json appear only after `sync`.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type item struct {
	Name  string `json:"name"`
	Notes string `json:"notes"`
}

func readItems(dir string) []item {
	files, _ := filepath.Glob(filepath.Join(dir, "item-*.json"))
	var items []item
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var it item
		if json.Unmarshal(b, &it) == nil {
			items = append(items, it)
		}
	}
	return items
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "fakerbw: no command")
		os.Exit(1)
	}
	dir := os.Getenv("FAKE_BW_DIR")
	switch os.Args[1] {
	case "unlocked":
		if os.Getenv("FAKE_RBW_LOCKED") == "1" {
			fmt.Fprintln(os.Stderr, "rbw: agent is locked")
			os.Exit(1)
		}
	case "unlock":
		if os.Getenv("FAKE_RBW_UNLOCK_FAILS") == "1" {
			fmt.Fprintln(os.Stderr, "rbw: unlock failed")
			os.Exit(1)
		}
	case "sync":
		files, _ := filepath.Glob(filepath.Join(dir, "pending-*.json"))
		for _, f := range files {
			base := strings.TrimPrefix(filepath.Base(f), "pending-")
			_ = os.Rename(f, filepath.Join(dir, "item-"+base))
		}
		_ = os.WriteFile(filepath.Join(dir, "sync-ran"), nil, 0o600)
	case "list": // list --fields name
		for _, it := range readItems(dir) {
			fmt.Println(it.Name)
		}
	case "get": // get <name> --raw
		name := ""
		for _, a := range os.Args[2:] {
			if !strings.HasPrefix(a, "-") {
				name = a
				break
			}
		}
		for _, it := range readItems(dir) {
			if it.Name == name {
				_ = json.NewEncoder(os.Stdout).Encode(it)
				return
			}
		}
		fmt.Fprintln(os.Stderr, "rbw get: no entry found")
		os.Exit(1)
	case "add": // add <name>; stdin: first line password, rest note body
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "fakerbw: add needs a name")
			os.Exit(1)
		}
		data, _ := io.ReadAll(os.Stdin)
		notes := ""
		if i := strings.Index(string(data), "\n"); i >= 0 {
			notes = string(data)[i+1:]
		}
		b, _ := json.Marshal(item{Name: os.Args[2], Notes: notes})
		name := fmt.Sprintf("item-%d.json", time.Now().UnixNano())
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "fakerbw:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "fakerbw: unknown command", os.Args[1])
		os.Exit(1)
	}
}
