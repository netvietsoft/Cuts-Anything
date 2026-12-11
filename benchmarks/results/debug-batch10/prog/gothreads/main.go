// A Go program with goroutines on several OS threads: work(n) is called
// with 7 first (from main), then from four goroutines; the exit code is
// the sum of work(7) and work(1..4) modulo 128.
package main

import (
	"os"
	"runtime"
	"sync"
)

//go:noinline
func work(n int) int {
	total := 0
	for i := 0; i < n*1000; i++ {
		total += i % 7
	}
	return n + total%3
}

func main() {
	runtime.GOMAXPROCS(4)
	sum := work(7)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 1; i <= 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			r := work(n)
			mu.Lock()
			sum += r
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	os.Exit(sum % 128)
}
