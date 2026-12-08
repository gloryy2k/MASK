package main

import (
	"errors"
	"os"
)

func main() {
	err := newRootCmd().Execute()
	if err == nil {
		return
	}
	var ee *exitErr
	if errors.As(err, &ee) {
		os.Exit(ee.code)
	}
	os.Exit(1)
}
