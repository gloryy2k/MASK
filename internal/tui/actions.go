package tui

// actionSpec is one CLI command the Actions tab can launch. It only knows
// how to build that command's argv - running it (and any approval gate
// inside it) is entirely the real `mask` binary's own job.
//
// "mode <module> <pkg>" is left out on purpose: it needs two free-text
// arguments (module id + pkg), which doesn't fit the tab's one-field input
// without a bigger form; "run <pkg>" already covers the common path.
type actionSpec struct {
	Name     string // shown in the list
	Desc     string // one-line caption shown under Name - same wording as the command's own cobra Short
	Sub      string // subcommand
	ArgLabel string // "" = no extra argument needed
	ArgFlag  string // "" = positional, else passed as this flag
	Gated    bool   // shown as a hint only - the real gate decides, not this
	HasPlan  bool   // supports --plan, so confirm shows the real step list
	Confirm  bool   // show a confirm screen at all before running
}

var actionSpecs = []actionSpec{
	{Name: "doctor", Desc: "kiểm dependency trên máy host", Sub: "doctor"},
	{Name: "devices", Desc: "liệt kê thiết bị adb + probe capability", Sub: "devices"},
	{Name: "scan <pkg>", Desc: "triage tĩnh: manifest + endpoint + framework + RASP", Sub: "scan", ArgLabel: "pkg", Confirm: true},
	{Name: "setup", Desc: "frida-server + CA system cert (gated) + proxy (gated)", Sub: "setup", ArgLabel: "ca-cert", ArgFlag: "--ca-cert", Gated: true, HasPlan: true, Confirm: true},
	{Name: "run <pkg>", Desc: "chạy mode engine theo profile (ssl-unpin)", Sub: "run", ArgLabel: "pkg", HasPlan: true, Confirm: true},
	{Name: "teardown", Desc: "detach + kill frida-server", Sub: "teardown", Gated: true, Confirm: true},
}

// defaultArg prefills the one input field from the project already loaded,
// so the common case (scan/run on the project's own target package) needs
// no typing at all.
func (m Model) defaultArg(spec actionSpec) string {
	if spec.ArgLabel == "pkg" && m.project != nil {
		return m.project.Target.Package
	}
	return ""
}

// buildArgv is the one place an Action's argv is built - shared by the
// --plan preview and the real run, so what was previewed is what runs
// (CONTRACTS §10 invariant 1, same spirit as the CLI's own --plan).
func (m Model) buildArgv(spec actionSpec, arg string, plan bool) []string {
	argv := []string{spec.Sub}
	if spec.ArgLabel != "" {
		if spec.ArgFlag == "" {
			argv = append(argv, arg)
		} else {
			argv = append(argv, spec.ArgFlag, arg)
		}
	}
	if m.projectName != "" {
		argv = append(argv, "--project", m.projectName)
	}
	if m.project != nil && m.project.Device != "" {
		argv = append(argv, "--device", m.project.Device)
	}
	if plan {
		argv = append(argv, "--plan", "--json")
	}
	return argv
}
