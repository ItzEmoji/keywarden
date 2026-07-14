// fakerbw emulates the subset of the rbw CLI keywarden uses, modelling rbw's
// real item shape: username, password and notes are distinct fields, and
// `get --raw` emits rbw's nested JSON. State: one item-*.json per entry in
// $FAKE_RBW_DIR. Entries stored as pending-*.json are invisible until `sync`,
// which is how a note created on another machine is simulated.
// FAKE_RBW_LOCKED=1 makes `unlocked` fail; FAKE_RBW_UNLOCK_FAILS=1 makes
// `unlock` fail.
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

// item is the fake's on-disk state, one file per entry.
type item struct {
	Name     string `json:"name"`
	Username string `json:"username"`
	Password string `json:"password"`
	Notes    string `json:"notes"`
}

// rawEntry mirrors the JSON real rbw prints for `get --raw`.
type rawEntry struct {
	ID     string   `json:"id"`
	Folder *string  `json:"folder"`
	Name   string   `json:"name"`
	Data   rawData  `json:"data"`
	Fields []string `json:"fields"`
	Notes  *string  `json:"notes"`
}

type rawData struct {
	Username *string  `json:"username"`
	Password string   `json:"password"`
	TOTP     *string  `json:"totp"`
	URIs     []string `json:"uris"`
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

// positional returns the non-flag arguments after the subcommand.
func positional(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "fakerbw: no command")
		os.Exit(1)
	}
	dir := os.Getenv("FAKE_RBW_DIR")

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
	case "list": // list --fields name,user
		for _, it := range readItems(dir) {
			fmt.Printf("%s\t%s\n", it.Name, it.Username)
		}
	case "get": // get <name> --raw
		args := positional(os.Args[2:])
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "fakerbw: get needs a name")
			os.Exit(1)
		}
		for _, it := range readItems(dir) {
			if it.Name != args[0] {
				continue
			}
			user, notes := it.Username, it.Notes
			_ = json.NewEncoder(os.Stdout).Encode(rawEntry{
				ID:     "fake-id",
				Name:   it.Name,
				Data:   rawData{Username: &user, Password: it.Password, URIs: []string{}},
				Fields: []string{},
				Notes:  &notes,
			})
			return
		}
		fmt.Fprintln(os.Stderr, "rbw get: no entry found")
		os.Exit(1)
	case "add": // add <name> [user]; stdin: first line password, rest notes
		args := positional(os.Args[2:])
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "fakerbw: add needs a name")
			os.Exit(1)
		}
		user := ""
		if len(args) > 1 {
			user = args[1]
		}
		data, _ := io.ReadAll(os.Stdin)
		password, notes := string(data), ""
		if i := strings.Index(password, "\n"); i >= 0 {
			password, notes = password[:i], password[i+1:]
		}
		// Real rbw stores the note with trailing whitespace stripped; a key
		// written with a trailing newline comes back without it.
		notes = strings.TrimRight(notes, "\n")
		b, _ := json.Marshal(item{Name: args[0], Username: user, Password: password, Notes: notes})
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
