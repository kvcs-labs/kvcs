// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"os"

	"github.com/kvcs-labs/kvcs/embedded"
)

func main() {
	if len(os.Args) != 3 {
		panic("expected database and fixture paths")
	}
	fixture, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	for _, request := range bytes.Split(bytes.TrimRight(fixture, "\r\n"), []byte{'\n'}) {
		result, err := embedded.Execute(os.Args[1], request)
		if err != nil {
			fmt.Printf("error:%s\n", err)
		} else {
			fmt.Println(string(result))
		}
	}
}
