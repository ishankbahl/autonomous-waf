package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
)

func main() {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: os.Getenv("OLD") == ""}}
	for _, page := range []string{"/", "/products/3", "/search?q=lamp"} {
		answer, err := client.Get("https://localhost:8443" + page)
		if err != nil {
			panic(err)
		}
		io.Copy(io.Discard, answer.Body)
		answer.Body.Close()
	}
}
