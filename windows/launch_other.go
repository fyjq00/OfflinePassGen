//go:build !windows

package main

import "fmt"

func launchDesktopWindow(url string) {
	fmt.Println("OfflinePassGen UI:", url)
}
