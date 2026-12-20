package main

import (
	"errors"
	"flag"
	"log"
	"os"

	"github.com/keshon/orem/apps/internal/exitnode"
)

func main() {
	err := exitnode.Run(os.Args[1:])
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}
