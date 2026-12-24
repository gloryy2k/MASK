package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/glory/mask/internal/device"
)

func (m Model) View() string {
	if m.quitting {
		return ""
	}
	if m.width == 0 {
		return "" // first frame, before the initial WindowSizeMsg
	}
	if m.width < minWidth || m.height < minHeight {
		return lipgloss.NewStyle().Padding(1, 2).Render(fmt.Sprintf(
			"terminal quá nhỏ (%dx%d) — cần tối thiểu %dx%d", m.width, m.height, minWidth, minHeight))
	}
	if m.showHelp {
		return m.renderHelp()
	}

	scope := m.renderScopeBar()
	status := m.renderStatusBar()
	g := m.geometry()

	main := m.renderMain(g.mainWidth, g.bodyHeight)
	panels := []string{main}
	if g.actionsWidth > 0 {
		panels = append(panels, " ", m.renderActionsPanel(g.actionsWidth, g.bodyHeight))
	}
	body := lipgloss.JoinHorizontal(lipgloss.Top, panels...)
	if g.devicesWidth > 0 {
		sidebar := m.renderDevices(g.devicesWidth, g.bodyHeight)
		body = lipgloss.JoinHorizontal(lipgloss.Top, sidebar, " ", body)
	}

	return lipgloss.JoinVertical(lipgloss.Left, scope, body, status)
}

func (m Model) renderScopeBar() string {
	if m.project == nil {
		msg := "không có project (--project <name>); 'mask init' trước"
		if m.projectErr != "" {
			msg = "project lỗi: " + m.projectErr
		}
		return styleScopeBar.Width(m.width).Render("mask — " + msg)
	}
	p := m.project
	parts := []string{
		"mask — " + m.projectName,
		"pkg:" + p.Target.Package,
		"device:" + p.Device,
		fmt.Sprintf("allow_pkg:%v", p.Scope.AllowPackages),
	}
	if p.Scope.Expires != "" {
		parts = append(parts, "exp:"+p.Scope.Expires)
	}
	line := strings.Join(parts, "  │  ")
	return styleScopeBar.Width(m.width).Render(truncateW(line, m.width-2))
}

func (m Model) renderDevices(w, h int) string {
	style := stylePanel.Width(w - 2).Height(h - 2)
	var b strings.Builder
	b.WriteString(styleHeader.Render("DEVICES"))
	b.WriteString("\n")
	if m.loadingDev {
		b.WriteString(styleMuted.Render("đang probe..."))
	} else if m.devicesErr != "" {
		b.WriteString(styleBad.Render("✗ " + truncateW(m.devicesErr, w-4)))
	} else if len(m.devices) == 0 {
		b.WriteString(styleMuted.Render("không có device (adb devices)"))
	} else {
		for _, d := range m.devices {
			b.WriteString(truncateW(fmt.Sprintf("▸ %s", d.Serial), w-4))
			b.WriteString("\n")
			b.WriteString(styleMuted.Render(truncateW(fmt.Sprintf("  %s/%s api%s", d.Kind, sigValue(d.ABI), sigValue(d.AndroidAPI)), w-4)))
			b.WriteString("\n")
			b.WriteString(truncateW("  "+signalLine("root", d.Root), w-4))
			b.WriteString("\n")
			b.WriteString(truncateW("  "+signalLine("zygisk", d.Zygisk), w-4))
			b.WriteString("\n")
		}
	}
	if m.project != nil {
		setup := m.project.LastSetupSnapshot()
		b.WriteString("\n")
		b.WriteString(styleHeader.Render("SETUP"))
		b.WriteString("\n")
		b.WriteString(truncateW(presenceLine("cert", setup.CertHash), w-4))
		b.WriteString("\n")
		b.WriteString(truncateW(presenceLine("proxy", setup.ProxyAddr), w-4))
	}
	return style.Render(b.String())
}

// sigValue renders a device.Signal's value as text — "?" for a probe that
// came back unknown (CONTRACTS §4: degrade independently, never guess).
func sigValue(s device.Signal) string {
	if s.Value == nil {
		return "?"
	}
	return fmt.Sprintf("%v", s.Value)
}

// signalLine renders one device.Capability probe (internal/device/
// capability.go) as "label: value", colored by what the value means —
// never color-only (statusStyle's own rule): the label text carries the
// meaning too, color is just emphasis.
func signalLine(label string, s device.Signal) string {
	val := sigValue(s)
	st := styleGood
	if s.Value == nil || val == "none" || val == "off" {
		st = styleWarn
	}
	return label + ": " + st.Render(val)
}

// presenceLine shows whether `mask setup` last recorded this as installed
// (core.ProjectConfig.LastSetup) — empty means never set up, or reverted by
// a later `mask teardown`.
func presenceLine(label, value string) string {
	if value == "" {
		return label + ": " + styleMuted.Render("chưa cài")
	}
	return label + ": " + styleGood.Render(value)
}

func (m Model) renderMain(w, h int) string {
	active := m.focus == focusMain
	style := stylePanel
	if active {
		style = stylePanelActive
	}
	style = style.Width(w - 2).Height(h - 2)
	var b strings.Builder

	if m.actionStage != stageList {
		b.WriteString(m.renderActionFlow(w - 4))
		return style.Render(b.String())
	}

	b.WriteString(m.renderTabs())
	b.WriteString("\n\n")
	switch m.activeTab {
	case tabFindings:
		b.WriteString(m.renderFindings(w - 4))
	case tabTraffic:
		b.WriteString(m.renderTraffic(w - 4))
	case tabApprovals:
		b.WriteString(m.renderApprovals(w - 4))
	default:
		b.WriteString(m.renderLog(w - 4))
	}
	return style.Render(b.String())
}

func (m Model) renderTabs() string {
	var rendered []string
	for _, t := range m.tabs() {
		if t == m.activeTab {
			rendered = append(rendered, styleTabOn.Render(t.String()))
		} else {
			rendered = append(rendered, styleTab.Render(t.String()))
		}
	}
	return strings.Join(rendered, " ")
}

func (m Model) renderLog(w int) string {
	if m.projectDir == "" {
		return styleMuted.Render("không có project — không đọc được audit.log")
	}
	if m.logErr != "" {
		return styleBad.Render("✗ " + m.logErr)
	}
	if len(m.logLines) == 0 {
		return styleMuted.Render("audit.log rỗng (chưa chạy lệnh nào chạm project này)")
	}
	var b strings.Builder
	for i, l := range m.logLines {
		line := fmt.Sprintf("%s [%s] %s", shortTS(l.TS), l.Actor, l.Summary())
		line = truncateW(line, w)
		if i == m.selected && m.activeTab == tabLog {
			b.WriteString(styleSelected.Render(line))
		} else {
			b.WriteString(line)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// renderTraffic lists `flow` events parsed out of the audit log (CONTRACTS
// §2: metadata only — host/method/path/status/decrypted, never a body; that
// stays in `sample`, which this tab never reads).
func (m Model) renderTraffic(w int) string {
	if m.projectDir == "" {
		return styleMuted.Render("không có project — không đọc được audit.log")
	}
	if m.logErr != "" {
		return styleBad.Render("✗ " + m.logErr)
	}
	flows := m.trafficLines()
	if len(flows) == 0 {
		return styleMuted.Render("chưa có flow nào (chạy 'mask run'/'mask mode' với --flow-log trước)")
	}
	var b strings.Builder
	for i, l := range flows {
		status := "decrypt?"
		st := statusStyle("unknown")
		if dec, ok := l.Raw["decrypted"].(bool); ok {
			if dec {
				status, st = "decrypted", statusStyle("ok")
			} else {
				status, st = "rejected", statusStyle("fail")
			}
		}
		line := fmt.Sprintf("%s %-7s %v %v %v  [%s]",
			shortTS(l.TS), l.Raw["method"], l.Raw["host"], l.Raw["path"], l.Raw["status"], status)
		line = truncateW(line, w)
		styled := st.Render(line)
		if i == m.selected && m.activeTab == tabTraffic {
			styled = styleSelected.Render(line)
		}
		b.WriteString(styled)
		b.WriteString("\n")
	}
	return b.String()
}

func (m Model) renderFindings(w int) string {
	if m.projectDir == "" {
		return styleMuted.Render("không có project — không đọc được findings.json")
	}
	if m.findErr != "" {
		return styleBad.Render("✗ " + m.findErr)
	}
	if len(m.findings) == 0 {
		return styleMuted.Render("chưa có finding (chạy 'mask scan' trước)")
	}
	var b strings.Builder
	for i, f := range m.findings {
		line := fmt.Sprintf("%s %s  %s  %s (%s)", statusSymbol(f.Status), f.ID, f.MastgTest, f.Title, f.Severity)
		line = truncateW(line, w)
		styled := statusStyle(f.Status).Render(line)
		if i == m.selected && m.activeTab == tabFindings {
			styled = styleSelected.Render(line)
		}
		b.WriteString(styled)
		b.WriteString("\n")
	}
	return b.String()
}

// renderApprovals lists every pending "approval.requested" this daemon has
// seen, oldest first - today always actor=agent, since the only thing that
// submits into a running `mask serve`'s Gate is an MCP tool call; a one-shot
// CLI command run separately builds its own Gate/approver and never reaches
// here. Each item is approved/denied one at a time (y/n below) - never a
// batch, by construction: there is no "approve all" key, matching CONTRACTS
// §6.5 for destructive capability classes.
func (m Model) renderApprovals(w int) string {
	if len(m.approvals) == 0 {
		b := styleMuted.Render("không có approval nào đang chờ")
		if m.lastApproval != "" {
			b += "\n" + m.lastApproval
		}
		return b
	}
	var b strings.Builder
	for i, a := range m.approvals {
		gated := ""
		if a.DeviceWide {
			gated = styleWarn.Render(" [DEVICE-WIDE]")
		}
		line := fmt.Sprintf("[%s] %s%s", a.Actor, a.Title, gated)
		line = truncateW(line, w)
		if i == m.selected {
			b.WriteString(styleSelected.Render(line))
		} else {
			b.WriteString(statusStyle("pending").Render(line))
		}
		b.WriteString("\n")
		if i == m.selected {
			b.WriteString(styleMuted.Render(truncateW(fmt.Sprintf("  target:%s  cap:%v", a.Target, a.Capabilities), w)))
			b.WriteString("\n")
			b.WriteString(styleMuted.Render(truncateW("  argv: mask "+strings.Join(a.Argv, " "), w)))
			b.WriteString("\n")
		}
	}
	if m.approveErr != "" {
		b.WriteString(styleBad.Render("✗ " + m.approveErr))
		b.WriteString("\n")
	}
	if m.lastApproval != "" {
		b.WriteString(styleMuted.Render(m.lastApproval))
	}
	return b.String()
}

// renderActionsPanel draws the right sidebar: just the command list plus a
// one-line caption for whichever item the cursor is on - full captions for
// everything at once was more clutter than help, so only the highlighted
// one gets shown.
func (m Model) renderActionsPanel(w, h int) string {
	active := m.focus == focusActions
	style := stylePanel
	if active {
		style = stylePanelActive
	}
	style = style.Width(w - 2).Height(h - 2)
	var b strings.Builder
	b.WriteString(styleHeader.Render("ACTIONS"))
	b.WriteString("\n")
	if m.lastRun != "" {
		runStyle := styleGood
		if strings.HasPrefix(m.lastRun, "✗") {
			runStyle = styleBad
		}
		b.WriteString(runStyle.Render(truncateW(m.lastRun, w-4)))
		b.WriteString("\n")
	}
	b.WriteString("\n")
	for i, spec := range actionSpecs {
		line := spec.Name
		if spec.Gated {
			line += "  ⚠"
		}
		line = truncateW(line, w-4)
		if active && i == m.actionIdx {
			b.WriteString(styleSelected.Render(line))
		} else {
			b.WriteString(line)
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
	b.WriteString(styleMuted.Render(truncateW(actionSpecs[m.actionIdx].Desc, w-4)))
	return style.Render(b.String())
}

// renderActionFlow draws the input/confirm steps of the Actions flow inside
// the main pane (more room than the sidebar for the argv/plan preview). A
// command is launched via tea.ExecProcess (see finishAction/runAction),
// which temporarily hands the real terminal to the mask binary itself, so
// there's no "running" state to render here.
func (m Model) renderActionFlow(w int) string {
	var b strings.Builder
	spec := actionSpecs[m.actionIdx]

	switch m.actionStage {
	case stageInput:
		b.WriteString(styleBold.Render(spec.Name + " — nhập " + spec.ArgLabel + " (Enter tiếp, Esc hủy)"))
		b.WriteString("\n")
		b.WriteString(spec.ArgLabel + ": " + styleSelected.Render(m.actionInput+" "))
		if m.actionErr != "" {
			b.WriteString("\n")
			b.WriteString(styleBad.Render("✗ " + m.actionErr))
		}

	case stageConfirm:
		b.WriteString(styleBold.Render(spec.Name + " — xác nhận (Enter chạy thật, Esc hủy)"))
		b.WriteString("\n")
		argv := m.buildArgv(spec, m.actionInput, false)
		b.WriteString(styleMuted.Render("mask " + strings.Join(argv, " ")))
		b.WriteString("\n\n")
		switch {
		case m.actionErr != "":
			b.WriteString(styleBad.Render("✗ " + m.actionErr))
		case spec.HasPlan && m.actionPlan == nil:
			b.WriteString(styleMuted.Render("đang tải plan..."))
		case spec.HasPlan:
			for _, s := range m.actionPlan.Steps {
				gated := ""
				if s.Gated {
					gated = styleWarn.Render(" [GATED: " + s.Capability + "]")
				}
				b.WriteString(fmt.Sprintf("%d. %s%s\n", s.N, s.Desc, gated))
			}
			if spec.Gated {
				b.WriteString(styleWarn.Render("⚠ mỗi bước [GATED] sẽ hỏi duyệt y/N riêng khi chạy thật (không batch)\n"))
			}
		case spec.Gated:
			b.WriteString(styleWarn.Render("⚠ sẽ hỏi duyệt y/N khi chạy thật (không batch)\n"))
		}
	}
	return b.String()
}

func (m Model) renderStatusBar() string {
	hints := "↑/↓/click/cuộn chọn  Tab/click chuyển  l actions  r làm mới  ? trợ giúp  q thoát"
	if m.resolve != nil {
		hints = "↑/↓/click/cuộn chọn  Tab/click chuyển  r làm mới  ? trợ giúp  q thoát"
	}
	switch m.actionStage {
	case stageInput:
		hints = "gõ giá trị  Enter tiếp  Esc hủy  ctrl+c thoát"
	case stageConfirm:
		hints = "Enter chạy thật  Esc hủy  ctrl+c thoát"
	default:
		if m.focus == focusActions {
			hints = "↑/↓ chọn action  Enter chạy  h quay lại  ? trợ giúp  q thoát"
		} else if m.activeTab == tabApprovals {
			hints = "↑/↓ chọn  y duyệt  n từ chối  Tab chuyển  ? trợ giúp  q thoát"
		}
	}
	return styleStatusBar.Width(m.width).Render(truncateW(hints, m.width))
}

func (m Model) renderHelp() string {
	lines := []string{
		styleBold.Render("MASK TUI — trợ giúp"),
		"",
		"↑/k, ↓/j   di chuyển trong danh sách đang xem",
		"Tab        chuyển giữa các tab",
		"chuột      click 1 tab để chuyển, click 1 dòng để chọn, cuộn để di chuyển",
		"r          làm mới devices + log + findings",
		"?          đóng/mở màn hình này",
		"q, ctrl+c  thoát",
		"",
	}
	if m.resolve != nil {
		lines = append(lines,
			styleMuted.Render("Approvals: mọi approval.requested đang chờ của 'mask serve' này -"),
			styleMuted.Render("hiện tại chỉ agent (gọi qua MCP tool) nộp vào đây; 1 lệnh CLI chạy"),
			styleMuted.Render("riêng (vd 'mask teardown' trong terminal khác) có gate/approver"),
			styleMuted.Render("riêng của nó, không hiện ở tab này. ↑/↓ chọn 1 cái, 'y' duyệt /"),
			styleMuted.Render("'n' từ chối - luôn từng cái, không có phím 'duyệt tất cả'"),
			styleMuted.Render("(CONTRACTS §6.5). Hết hạn (15') tự động deny."),
			"",
		)
		if m.mcpInfo != "" {
			lines = append(lines, styleMuted.Render("mcp: "+m.mcpInfo), "")
		}
	} else {
		lines = append(lines,
			styleMuted.Render("Actions (panel bên phải): l để focus, ↑/↓ chọn lệnh, Enter chạy"),
			styleMuted.Render("(tham số còn thiếu sẽ hỏi trước, doctor/devices chạy ngay). Lệnh"),
			styleMuted.Render("gated (setup/teardown) hiện bước thật qua --plan để xác nhận trước;"),
			styleMuted.Render("khi chạy thật, TUI nhường hẳn terminal cho chính 'mask <lệnh>'"),
			styleMuted.Render("(tea.ExecProcess) - duyệt y/N là CLI thật, từng bước riêng, không"),
			styleMuted.Render("batch. Xong tự động resume + làm mới."),
			"",
		)
	}
	lines = append(lines,
		styleMuted.Render("Traffic đọc event `flow` từ audit.log (metadata: host/method/path/"),
		styleMuted.Render("status/decrypted) - ghi bởi 'mask run'/'mask mode --flow-log'."),
		"",
		styleMuted.Render("nhấn ? để quay lại"),
	)
	return lipgloss.NewStyle().Padding(1, 2).Render(strings.Join(lines, "\n"))
}

func truncateW(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= w {
		return s
	}
	return lipgloss.NewStyle().MaxWidth(w).Render(s)
}

func shortTS(ts string) string {
	if len(ts) >= 19 {
		return ts[11:19] // HH:MM:SS from RFC3339
	}
	return ts
}
