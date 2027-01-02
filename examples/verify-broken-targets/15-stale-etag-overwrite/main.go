package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: go run main.go [broken|fixed]")
		os.Exit(1)
	}

	mode := os.Args[1]

	switch mode {
	case "broken":
		runScenario(false)
	case "fixed":
		runScenario(true)
	default:
		fmt.Fprintln(os.Stderr, "Invalid mode. Use broken or fixed.")
		os.Exit(1)
	}
}

func runScenario(enforceETag bool) {
	currentData := "Updated by Client B"
	currentETag := `"v2"`

	staleETag := `"v1"`
	newData := "Updated by Client A"

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if enforceETag && r.Header.Get("If-Match") != currentETag {
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = fmt.Fprintln(w, "412 Precondition Failed")
			return
		}

		currentData = newData
		currentETag = `"v3"`

		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, "200 OK")
	})

	req := httptest.NewRequest(http.MethodPut, "/resource", nil)
	req.Header.Set("If-Match", staleETag)

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	fmt.Println("Client A used ETag:", staleETag)
	fmt.Println("HTTP Status:", recorder.Code)
	fmt.Println("Final data:", currentData)

	if enforceETag {
		if recorder.Code == http.StatusPreconditionFailed &&
			currentData == "Updated by Client B" {
			fmt.Println("PASS: Stale update rejected.")
			os.Exit(0)
		}

		fmt.Fprintln(os.Stderr, "FAIL: Fixed API did not preserve newer data.")
		os.Exit(1)
	}

	if recorder.Code == http.StatusOK &&
		currentData == "Updated by Client A" {
		fmt.Println("EXPECTED FAILURE: Stale update overwrote newer data.")
		os.Exit(2)
	}

	fmt.Fprintln(os.Stderr, "Unexpected broken API behaviour.")
	os.Exit(1)
}
