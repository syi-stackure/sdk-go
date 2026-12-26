// Command example is the README's Quickstart: a page that names who signed in.
package main

import (
	"fmt"
	"net/http"

	"stackure.com/sdk-go"
)

func main() {
	http.Handle("/", stackure.Auth()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Signed in as", stackure.UserFromContext(r.Context()).UserEmail)
	})))
	http.ListenAndServe(":8080", nil)
}
