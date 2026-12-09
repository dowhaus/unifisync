package main

import (
	"github.com/dowhaus/apprun"
	"github.com/dowhaus/unifisync/internal/cmd"
)

func main() {
	myApp := apprun.NewCLI(
		cmd.RootCmd,
		"unifisync",
		"Declaratively reconcile UniFi Network configuration via local controller API",
		apprun.WithAutoDotEnv(true),
	)
	myApp.Run()
}
