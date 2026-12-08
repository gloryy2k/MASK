package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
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
			"terminal qua nho (%dx%d) — can toi thieu %dx%d", m.width, m.height, minWidth, minHeight))
	}
	if m.showHelp {
		return m.renderHelp()
	}

	scope := m.renderScopeBar()
	status := m.renderStatusBar()
	bodyHeight := m.height - lipgloss.Height(scope) - lipgloss.Height(status)
	if bodyHeight < 1 {
		bodyHeight = 1
	}

	sidebarWidth := 22
	if m.width < 60 {
		sidebarWidth = 0
	}
	mainWidth := m.width - sidebarWidth
	if sidebarWidth > 0 {
		mainWidth -= 1 // gutter
	}

	main := m.renderMain(mainWidth, bodyHeight)
	var body string
	if sidebarWidth > 0 {
		sidebar := m.renderDevices(sidebarWidth, bodyHeight)
		body = lipgloss.JoinHorizontal(lipgloss.Top, sidebar, " ", main)
	} else {
		body = main
	}

	return lipgloss.JoinVertical(lipgloss.Left, scope, body, status)
}

func (m Model) renderScopeBar() string {
	if m.project == nil {
		msg := "khong co project (--project <name>); 'mask init' truoc"
		if m.projectErr != "" {
			msg = "project loi: " + m.projectErr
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
	b.WriteString(styleBold.Render("DEVICES"))
	b.WriteString("\n")
	if m.loadingDev {
		b.WriteString(styleMuted.Render("dang probe..."))
	} else if m.devicesErr != "" {
		b.WriteString(styleBad.Render("✗ " + truncateW(m.devicesErr, w-4)))
	} else if len(m.devices) == 0 {
		b.WriteString(styleMuted.Render("khong co device (adb devices)"))
	} else {
		for _, d := range m.devices {
			line := fmt.Sprintf("▸ %s", d.Serial)
			b.WriteString(truncateW(line, w-4))
			b.WriteString("\n")
			b.WriteString(styleMuted.Render(fmt.Sprintf("  %s/%v", d.Kind, d.ABI.Value)))
			b.WriteString("\n")
		}
	}
	return style.Render(b.String())
}

func (m Model) renderMain(w, h int) string {
	style := stylePanelActive.Width(w - 2).Height(h - 2)
	var b strings.Builder
	b.WriteString(m.renderTabs())
	b.WriteString("\n\n")

	switch m.activeTab {
	case tabFindings:
		b.WriteString(m.renderFindings(w - 4))
	case tabTraffic:
		b.WriteString(m.renderTraffic(w - 4))
	default:
		b.WriteString(m.renderLog(w - 4))
	}
	return style.Render(b.String())
}

func (m Model) renderTabs() string {
	tabs := []tab{tabLog, tabFindings, tabTraffic}
	var rendered []string
	for _, t := range tabs {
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
		return styleMuted.Render("khong co project — khong doc duoc audit.log")
	}
	if m.logErr != "" {
		return styleBad.Render("✗ " + m.logErr)
	}
	if len(m.logLines) == 0 {
		return styleMuted.Render("audit.log rong (chua chay lenh nao cham project nay)")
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
		return styleMuted.Render("khong co project — khong doc duoc audit.log")
	}
	if m.logErr != "" {
		return styleBad.Render("✗ " + m.logErr)
	}
	flows := m.trafficLines()
	if len(flows) == 0 {
		return styleMuted.Render("chua co flow nao (chay 'mask run'/'mask mode' voi --flow-log truoc)")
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
		return styleMuted.Render("khong co project — khong doc duoc findings.json")
	}
	if m.findErr != "" {
		return styleBad.Render("✗ " + m.findErr)
	}
	if len(m.findings) == 0 {
		return styleMuted.Render("chua co finding (chay 'mask scan' truoc)")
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

func (m Model) renderStatusBar() string {
	hints := "↑/↓ chon  Tab chuyen  r lam moi  ? tro giup  q thoat"
	return styleStatusBar.Width(m.width).Render(truncateW(hints, m.width))
}

func (m Model) renderHelp() string {
	lines := []string{
		styleBold.Render("MASK TUI — tro giup"),
		"",
		"↑/k, ↓/j   di chuyen trong danh sach dang xem",
		"Tab        chuyen Log -> Findings -> Traffic",
		"r          lam moi devices + log + findings",
		"?          dong/mo man hinh nay",
		"q, ctrl+c  thoat",
		"",
		styleMuted.Render("Traffic doc event `flow` tu audit.log (metadata: host/method/path/"),
		styleMuted.Render("status/decrypted) - ghi boi 'mask run'/'mask mode --flow-log'. Khong"),
		styleMuted.Render("co approval-queue song: duyet gated action hien qua --approve khi"),
		styleMuted.Render("chay 'mask setup'/'teardown'/'mode'/'run' (can agent/MCP v1.x de"),
		styleMuted.Render("duyet tu xa qua TUI)."),
		"",
		styleMuted.Render("nhan ? de quay lai"),
	}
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
