package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: relythra-replay <report-directory> <runtime|slow-sql>")
		os.Exit(2)
	}
	if err := diagnosissnapshot.Replay(context.Background(), os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Replayed %s diagnosis. All diagnosis fields match.\n", os.Args[2])
}
