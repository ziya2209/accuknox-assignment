package main

import (
	"log"
	"net/http"
)

func main() {
	// A simple handler that responds to HTTP requests.
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("Received request on %s", r.Host)
		w.Write([]byte("Hello from myprocess"))
	})

	allowedPort := ":4040"
	blockedPort := ":8080"

	log.Printf("Starting server. Allowed port: %s, Blocked port: %s", allowedPort, blockedPort)

	go func() {
		err := http.ListenAndServe(blockedPort, nil)
		if err != nil {
			log.Fatalf("Failed to start server on blocked port %s: %v", blockedPort, err)
		}
	}()

	err := http.ListenAndServe(allowedPort, nil)
	if err != nil {
		log.Fatalf("Failed to start server on allowed port %s: %v", allowedPort, err)
	}
}
