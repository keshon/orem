// Command node runs OREM traffic node capabilities.
package main

import (
	"errors"
	"flag"
	"log"
	"os"

	"github.com/keshon/orem/apps/internal/exitnode"
	"github.com/keshon/orem/apps/internal/relay"
)

func main() {
	args := os.Args[1:]
	var err error
	if len(args) > 0 && args[0] == "exit" {
		err = exitnode.Run(args[1:])
	} else {
		err = relay.Run(args)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
