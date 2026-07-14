// Package testutil holds helpers shared by tests across packages.
package testutil

import (
	"os/exec"
	"regexp"
	"testing"
)

var (
	sockRe = regexp.MustCompile(`SSH_AUTH_SOCK=([^;]+);`)
	pidRe  = regexp.MustCompile(`SSH_AGENT_PID=([0-9]+);`)
)

// StartAgent spawns a dedicated ssh-agent for the test and returns its socket
// path. The agent is killed automatically when the test finishes.
func StartAgent(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("ssh-agent", "-s").Output()
	if err != nil {
		t.Skipf("cannot start ssh-agent: %v", err)
	}
	sockM := sockRe.FindSubmatch(out)
	pidM := pidRe.FindSubmatch(out)
	if sockM == nil || pidM == nil {
		t.Fatalf("cannot parse ssh-agent output: %s", out)
	}
	pid := string(pidM[1])
	t.Cleanup(func() { _ = exec.Command("kill", pid).Run() })
	return string(sockM[1])
}
