package main

import "fmt"

// Version is overridden at link time via -ldflags "-X main.Version=...".
var Version = "v0.1.0-alpha"

func versionString() string {
	return fmt.Sprintf("sagactl %s", Version)
}

func main() {
	fmt.Println(versionString())
}
