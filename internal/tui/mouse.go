package tui

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// panelGeometry is View()'s own panel layout (sidebar/main/actions widths,
// body top/height) factored out so a mouse click can be hit-tested against
// exactly the layout that was drawn - View has a value receiver, so it
// can't stash click zones on m while rendering; recomputing from the same
// model fields it already uses is the single source of truth instead.
type panelGeometry struct {
	devicesWidth, mainX, mainWidth, actionsX, actionsWidth, bodyTop, bodyHeight int
}

func (m Model) geometry() panelGeometry {
	bodyTop := lipgloss.Height(m.renderScopeBar())
	bodyHeight := m.height - bodyTop - lipgloss.Height(m.renderStatusBar())
	if bodyHeight < 1 {
		bodyHeight = 1
	}

	devicesWidth := 22
	if m.width < 60 {
		devicesWidth = 0
	}
	actionsWidth := 26
	if m.width < 100 || m.resolve != nil {
		actionsWidth = 0
	}
	mainWidth := m.width - devicesWidth - actionsWidth
	mainX := 0
	if devicesWidth > 0 {
		mainWidth--
		mainX = devicesWidth + 1
	}
	actionsX := 0
	if actionsWidth > 0 {
		mainWidth--
		actionsX = mainX + mainWidth + 1
	}
	return panelGeometry{devicesWidth, mainX, mainWidth, actionsX, actionsWidth, bodyTop, bodyHeight}
}

// handleMouse turns a click/wheel into exactly what the matching key press
// already does (switch tab, move selection) - never a substitute for the
// deliberate key (y/n, Enter) that actually runs or approves something, so
// a misclick can't do more than a misplaced arrow key already could.
func (m Model) handleMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	if m.actionStage != stageList {
		return m, nil // input/confirm flow is keyboard-only, same as today
	}
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		return m.moveSelection(-1)
	case tea.MouseButtonWheelDown:
		return m.moveSelection(1)
	}
	if msg.Action != tea.MouseActionPress || msg.Button != tea.MouseButtonLeft {
		return m, nil
	}

	g := m.geometry()
	contentTop := g.bodyTop + 1 // +1: panel's own top border row

	if g.mainWidth > 0 && msg.X >= g.mainX+2 && msg.X < g.mainX+2+(g.mainWidth-4) {
		if msg.Y == contentTop {
			if t, ok := m.tabAt(msg.X - (g.mainX + 2)); ok {
				m.activeTab = t
				m.selected = 0
			}
			return m, nil
		}
		if i, ok := m.listRowAt(msg.Y - (contentTop + 2)); ok { // +2: tab line + blank line
			m.selected = i
		}
		return m, nil
	}

	if g.actionsWidth > 0 && msg.X >= g.actionsX+2 && msg.X < g.actionsX+2+(g.actionsWidth-4) {
		headerLines := 2 // "ACTIONS" + blank line, see renderActionsPanel
		if m.lastRun != "" {
			headerLines = 3
		}
		if i, ok := indexAt(msg.Y-(contentTop+headerLines), len(actionSpecs)); ok {
			m.focus = focusActions
			m.actionIdx = i
		}
	}
	return m, nil
}

// tabAt maps an x offset (relative to the tab bar's own start) to the tab
// it falls within - mirrors renderTabs' styleTab/styleTabOn Padding(0,1)
// plus the single-space join between labels.
func (m Model) tabAt(xOffset int) (tab, bool) {
	if xOffset < 0 {
		return 0, false
	}
	x := 0
	for _, t := range m.tabs() {
		w := lipgloss.Width(styleTab.Render(t.String()))
		if xOffset >= x && xOffset < x+w {
			return t, true
		}
		x += w + 1 // the separator renderTabs joins labels with
	}
	return 0, false
}

// listRowAt maps a y offset (relative to the active tab's own first list
// row) to an item index. Every tab's rows are 1 line each except
// Approvals, where the selected item alone expands to 3 (renderApprovals'
// target/capabilities/argv detail lines).
func (m Model) listRowAt(yOffset int) (int, bool) {
	if m.activeTab != tabApprovals {
		return indexAt(yOffset, m.activeListLen())
	}
	if yOffset < 0 {
		return 0, false
	}
	acc := 0
	for i := range m.approvals {
		lines := 1
		if i == m.selected {
			lines = 3
		}
		if yOffset < acc+lines {
			return i, true
		}
		acc += lines
	}
	return 0, false
}

func indexAt(offset, n int) (int, bool) {
	if offset < 0 || offset >= n {
		return 0, false
	}
	return offset, true
}
