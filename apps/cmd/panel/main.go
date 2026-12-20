package main

import (
	"github.com/keshon/orem/apps/internal/panel"
	"log"
	"os"
)

func main() {
	if err := panel.Run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
