package tui

import "github.com/charmbracelet/lipgloss"

// Theme: start monochrome, color only where it earns its place (status,
// active state, severity) — tui-design skill, Color and Emphasis.
var (
	colBase   = lipgloss.Color("252")
	colMuted  = lipgloss.Color("243")
	colAccent = lipgloss.Color("86")  // cyan — active tab / selection
	colGood   = lipgloss.Color("78")  // green — ok / pass
	colWarn   = lipgloss.Color("221") // yellow — warn / partial
	colBad    = lipgloss.Color("203") // red — fail / error / denied

	styleBase   = lipgloss.NewStyle().Foreground(colBase)
	styleMuted  = lipgloss.NewStyle().Foreground(colMuted)
	styleBold   = lipgloss.NewStyle().Bold(true)
	styleGood   = lipgloss.NewStyle().Foreground(colGood)
	styleWarn   = lipgloss.NewStyle().Foreground(colWarn)
	styleBad    = lipgloss.NewStyle().Foreground(colBad)
	styleTab    = lipgloss.NewStyle().Foreground(colMuted).Padding(0, 1)
	styleTabOn  = lipgloss.NewStyle().Foreground(colAccent).Bold(true).Padding(0, 1).Underline(true)
	styleHeader = lipgloss.NewStyle().Foreground(colAccent).Bold(true)

	styleScopeBar = lipgloss.NewStyle().
			Foreground(lipgloss.Color("0")).
			Background(colAccent).
			Bold(true).
			Padding(0, 1)

	stylePanel = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(colMuted).
			Padding(0, 1)

	stylePanelActive = stylePanel.BorderForeground(colAccent)

	styleStatusBar = lipgloss.NewStyle().Foreground(colMuted)
	styleSelected  = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(colAccent)
)

// statusStyle picks a status color: never color-only (callers still prefix
// a ✓/✗/! symbol — tui-design skill, Accessibility).
func statusStyle(status string) lipgloss.Style {
	switch status {
	case "ok", "pass", "allow", "running":
		return styleGood
	case "warn", "partial", "pending":
		return styleWarn
	case "fail", "error", "deny", "denied", "timeout":
		return styleBad
	default:
		return styleMuted
	}
}

func statusSymbol(status string) string {
	switch status {
	case "ok", "pass", "allow":
		return "✓"
	case "fail", "error", "deny", "denied", "timeout":
		return "✗"
	case "warn", "partial", "pending", "running":
		return "!"
	default:
		return "○"
	}
}
