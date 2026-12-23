package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/glory/mask/internal/core"
	"github.com/glory/mask/internal/daemon"
)

func newServeCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Chay daemon dai han cho 1 project (--project) - nen cho lop agent-driving qua MCP (v1.x)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServe()
		},
	}
}

// runServe keeps one project's Core (Bus/Gate/Queue) alive across many
// calls instead of each CLI command building its own and exiting - what
// Phase 3's MCP tools and Phase 4's TUI Approvals view will both talk to.
// At most one `mask serve` per project: it holds serve.lock for its whole
// life (separate from ProjectConfig.Save's own short-lived .lock, so the
// daemon can still Save() internally without self-deadlocking).
func runServe() error {
	const command = "serve"
	proj, dir, errResult := requireProject(command)
	if errResult != nil {
		return errResult
	}

	lifeLock, err := core.AcquireLock(filepath.Join(dir, "serve.lock"))
	if err != nil {
		return emit(command, nil, nil, &core.Error{
			Code: command + ".locked", Msg: "project nay dang co 'mask serve' khac chay: " + err.Error(), Where: command,
		}, core.ExitGeneral)
	}
	defer lifeLock.Release()

	d, err := daemon.New(proj, dir)
	if err != nil {
		return emit(command, nil, nil, &core.Error{Code: command + ".start_failed", Msg: err.Error(), Where: command}, core.ExitGeneral)
	}
	defer d.Close()

	mcpAddr, mcpToken, stopMCP, err := startMCPServer(d)
	if err != nil {
		return emit(command, nil, nil, &core.Error{Code: command + ".mcp_start_failed", Msg: err.Error(), Where: command}, core.ExitGeneral)
	}
	defer stopMCP()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchApprovals(ctx, d)

	fmt.Printf("mask serve: project=%s pkg=%s device=%s - Ctrl+C de dung\n", proj.Name, proj.Target.Package, proj.Device)
	fmt.Printf("mcp: http://%s/  (header: Authorization: Bearer %s)\n", mcpAddr, mcpToken)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\nmask serve: dang dung...")
	return exit(core.ExitOK)
}

// watchApprovals is the baseline human-control surface before a TUI
// Approvals view exists (Phase 4): the terminal that started `mask serve`
// is where any actor's (agent or human) pending approval surfaces, reusing
// the same y/N convention as the CLI's own interactive prompt (approve.go).
func watchApprovals(ctx context.Context, d *daemon.Daemon) {
	sub := d.Bus.Subscribe()
	defer d.Bus.Unsubscribe(sub)
	reader := bufio.NewReader(os.Stdin)
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub:
			if ev.Type != "approval.requested" {
				continue
			}
			id, _ := ev.Fields["approval_id"].(string)
			fmt.Printf("\n○ [%s] can duyet: %v\n", ev.Actor, ev.Fields["title"])
			fmt.Printf("  target: %v  capabilities: %v\n", ev.Fields["target"], ev.Fields["capabilities"])
			fmt.Printf("  argv: %v\n", ev.Fields["argv"])
			fmt.Print("  Duyet hanh dong nay? [y/N]: ")
			line, err := reader.ReadString('\n')
			decision := core.DecisionDeny
			if err == nil && isApprovalYes(line) {
				decision = core.DecisionAllow
			}
			d.Resolve(id, decision)
		}
	}
}
