package actions

import "github.com/glory/mask/internal/core"

// failEnvelope builds an error envelope for command - a small helper so
// every action doesn't repeat NewEnvelope+Fail by hand.
func failEnvelope(command string, e *core.Error, code int) (*core.Envelope, int) {
	env := core.NewEnvelope(command, nil, nil)
	env.Fail(e)
	return env, code
}
