//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// ctrlBreakChildEnv makes the test binary the child of
// TestWindowsCtrlBreakStopsARoleCleanly: it runs `signalgate serve` through
// run, with a stand-in for the role.
const ctrlBreakChildEnv = "SG_MAIN_TEST_CTRL_BREAK_CHILD"

// The lines the child's stand-in role writes to stderr: once its context
// is live (run's signal handling is in place), and once that context ends
// and it drains.
const (
	childListening = "stand-in serve: listening"
	childDrained   = "stand-in serve: shutting down"
)

// TestWindowsCtrlBreakStopsARoleCleanly: on Windows, Go delivers Ctrl+C
// and Ctrl+Break as SIGINT, which run's role context listens for, so a
// console's Ctrl+Break (or a service wrapper that stops a role with it)
// cancels the role, which drains and exits 0. A forced kill sends no
// signal and stops the process where it is. The child runs `signalgate
// serve` in a process group of its own, through the binary's own
// dispatch and signal handling; the role's body is a stand-in, because
// serve needs Postgres at its schema version, even in dev mode, and a
// Windows host has no Linux containers to run it in.
func TestWindowsCtrlBreakStopsARoleCleanly(t *testing.T) {
	if os.Getenv(ctrlBreakChildEnv) != "" {
		ctrlBreakChild()
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsCtrlBreakStopsARoleCleanly$", "-test.count=1")
	cmd.Env = append(os.Environ(), ctrlBreakChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	cmd.Stdout = io.Discard
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	var got []string
	for !slices.Contains(got, childListening) {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("the child ended before its role ran (%v): %q", cmd.Wait(), got)
			}
			got = append(got, line)
		case <-ctx.Done():
			t.Fatalf("the child's role did not start within a minute: %q", got)
		}
	}
	if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(cmd.Process.Pid)); err != nil {
		t.Fatalf("send Ctrl+Break to the child's process group: %v (the test needs a console it shares with the child)", err)
	}
	for line := range lines {
		got = append(got, line)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		t.Errorf("the child exited %#x after Ctrl+Break, want 0 (%#x is a stop without a drain): %q", exit.ExitCode(), 0xC000013A, got)
	case err != nil:
		t.Errorf("the child: %v: %q", err, got)
	}
	if !slices.Contains(got, childDrained) {
		t.Errorf("the child's role did not drain: %q", got)
	}
}

// ctrlBreakChild runs `signalgate serve` with a stand-in role that waits
// for its context to end, then reports the drain, and exits with run's
// status.
func ctrlBreakChild() {
	runServe = func(ctx context.Context, _ string) error {
		fmt.Fprintln(os.Stderr, childListening)
		<-ctx.Done()
		fmt.Fprintln(os.Stderr, childDrained)
		return nil
	}
	os.Exit(run([]string{"serve"}, os.Stdout, os.Stderr))
}
