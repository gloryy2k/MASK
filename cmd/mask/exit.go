package main

// exitErr carries a CONTRACTS §1 exit code out of cobra's RunE so main() can
// os.Exit with the right code without every command calling os.Exit itself.
type exitErr struct{ code int }

func (e *exitErr) Error() string { return "exit" }

// exit returns nil for code 0 (success) or an *exitErr otherwise.
func exit(code int) error {
	if code == 0 {
		return nil
	}
	return &exitErr{code: code}
}
