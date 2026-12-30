package gateway

import (
	"os"
	"os/exec"
	"slices"
	"testing"
)

func TestIsolateClaudeUsesRunningGateway(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const dir = "/tmp/claude-run-test"
	const claude = "/config/cache/magpie/claude-code/2.1.337/claude"
	for _, argv := range [][]string{
		{self, "claude-tui-helper", claude, "-p", "--tools", ""},
		{claude, "-p", "--output-format", "stream-json"},
	} {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Dir = dir
		if err := isolateClaude(cmd, dir); err != nil {
			t.Fatal(err)
		}
		want := append([]string{self, "kr58-isolate", dir}, argv...)
		if cmd.Path != self || cmd.Dir != dir || !slices.Equal(cmd.Args, want) {
			t.Errorf("path %q dir %q args %q, want %q in %q with %q", cmd.Path, cmd.Dir, cmd.Args, self, dir, want)
		}
	}
}
