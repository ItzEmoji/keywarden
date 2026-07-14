// fakebw emulates the subset of the Bitwarden CLI keywarden uses.
// State: one JSON file per created item in $FAKE_BW_DIR.
// FAKE_BW_STATUS overrides the reported vault status (default "unlocked").
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "fakebw: no command")
		os.Exit(1)
	}
	dir := os.Getenv("FAKE_BW_DIR")
	switch os.Args[1] {
	case "status":
		status := os.Getenv("FAKE_BW_STATUS")
		if status == "" {
			status = "unlocked"
		}
		fmt.Printf(`{"status":%q}`, status)
	case "unlock":
		fmt.Print("fake-session-token")
	case "login":
		// pretend success
	case "list": // list items --search <term>
		term := ""
		for i, a := range os.Args {
			if a == "--search" && i+1 < len(os.Args) {
				term = os.Args[i+1]
			}
		}
		files, _ := filepath.Glob(filepath.Join(dir, "item-*.json"))
		items := []map[string]any{}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			var it map[string]any
			if json.Unmarshal(b, &it) != nil {
				continue
			}
			if name, _ := it["name"].(string); strings.Contains(name, term) {
				items = append(items, it)
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(items)
	case "create": // create item <base64-json>
		if len(os.Args) < 4 || os.Args[2] != "item" {
			fmt.Fprintln(os.Stderr, "fakebw: bad create")
			os.Exit(1)
		}
		data, err := base64.StdEncoding.DecodeString(os.Args[3])
		if err != nil {
			fmt.Fprintln(os.Stderr, "fakebw: bad base64:", err)
			os.Exit(1)
		}
		name := fmt.Sprintf("item-%d.json", time.Now().UnixNano())
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "fakebw:", err)
			os.Exit(1)
		}
		fmt.Print("{}")
	default:
		fmt.Fprintln(os.Stderr, "fakebw: unknown command", os.Args[1])
		os.Exit(1)
	}
}
