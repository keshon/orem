package main

import (
	"errors"
	"flag"
	"log"
	"os"

	"github.com/keshon/orem/apps/internal/relay"
)

func main() {
	err := relay.Run(os.Args[1:])
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
