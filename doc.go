// Package stackure is the Go SDK for the Stackure authentication API.
//
// Stackure provides sign-in and app access for your people and your
// partners. This SDK wraps the public API behind 8 free functions and the
// Auth and MCP middleware.
//
// # Quickstart
//
// Protect an HTTP route:
//
//	http.Handle("/admin", stackure.Auth()(handler))
//
// Access the authenticated user inside the handler:
//
//	user := stackure.UserFromContext(r.Context())
//
// Manual verification without middleware:
//
//	result := stackure.Verify(r)
//	if result.Authenticated {
//	    // use result.User
//	}
//
// Send a magic-link email:
//
//	_, err := stackure.SendMagicLink("user@example.com")
//
// Sign the user out:
//
//	http.HandleFunc("/logout", stackure.Logout)
//
// Mount Logout on the path alone, with no method in the pattern, so every
// request to it reaches the SDK. Trigger it with a form or button that POSTs
// from the app's own page; a link or any other request is sent to Stackure's
// sign-out page, where the user confirms.
//
// That POST signs the user out of Stackure everywhere with a server-side call,
// clears the app's cookie and redirects to Stackure. If the call fails, the
// redirect goes to Stackure's sign-out page, where the user can finish signing
// out.
//
// # Sign-in handoff
//
// Stackure's session cookie is scoped to the Stackure host and is never
// visible to your app. After a successful magic-link sign-in, Stackure hands
// the browser back to the app's registered URL with a session_token POST form
// field: an app-scoped session token valid only for this app, accepted by the
// validate endpoint for your app ID and never by Stackure itself.
//
// The Auth middleware consumes it automatically: it validates the token, stores
// it in a stackure_session cookie on your own domain and redirects to the same
// URL as a GET.
// Invalid tokens are ignored, and handoff bodies over 4 KB are ignored (treated
// as no token) and passed to your app untouched.
//
// On localhost or 127.0.0.1 with the app's development secret, sign-in
// returns to the page that asked for it: Stackure posts a one-time code there,
// and the Auth middleware swaps it for a session using the secret and a check
// value it keeps in a cookie. Only app admins of the organization that added
// the app can sign in this way.
//
// People can open a newly registered app once an app admin gives it to
// everyone in the organization or to one of their teams in Stackure. App
// admins and the owner can always open it, so they can test sign-in first.
//
// # Session binding
//
// Sessions are not bound to the browser's user agent or IP address. On every
// call it makes for a request, the SDK still forwards the browser's User-Agent
// and sends its IP address in Stackure-Client-IP: the first X-Forwarded-For
// entry, else the connection's address. They are informational only;
// validation does not depend on them.
//
// Every request with a session token is validated against Stackure, so revoking
// a session takes effect immediately. Requests without a well-formed token get
// the sign-in URL without a Stackure call, except under Auth on localhost,
// where the sign-in URL comes from Stackure.
//
// # Content negotiation
//
// The Auth middleware inspects the Accept header. Browser requests (Accept:
// text/html) redirect to the sign-in URL on 401, and to a Stackure page that
// says sign-in couldn't be confirmed when the check fails. API requests
// (Accept: application/json) receive a JSON error body.
//
// # MCP
//
// Protect an MCP route:
//
//	http.Handle("/mcp", stackure.MCP()(mcpHandler))
//
// AI clients such as Claude, Claude Code, VS Code and Cursor sign users in
// through Stackure and send the credential it issues as a bearer token. This
// one line checks every MCP request against Stackure in real time with the same
// app ID and secret. There is no extra setup.
//
// The MCP endpoint must be served from the same site as the app's registered
// URL unless an MCP URL is set for the app in Stackure. The SDK tells Stackure
// which endpoint was reached from the request's scheme, Host header and path.
//
// The user is attached to the request context as with Auth. A request that is
// not signed in gets a 401 whose WWW-Authenticate header tells the AI client
// where to sign in, and a check that cannot be completed gets a 503. The MCP
// middleware never redirects and never reads or sets a cookie.
//
// # Identity facts
//
// Every authenticated User, from Auth or MCP, also carries 2 facts from the
// user's Stackure org: UserIsAppAdmin is true when the user is an app admin or
// owner there, in charge of the org's apps, and UserTeams lists the Stackure
// teams they belong to (empty when none). Stackure defines no in-app
// permissions; the app decides what these mean.
//
// List the users in the caller's org who can open the app, and the teams that
// have it, for pickers and sharing. Each call returns one page, sorted by name:
//
//	page, err := stackure.DirectoryUsers(r, stackure.DirectoryOptions{Query: "ada"})
//	// page.Items, page.NextCursor, page.Total
//	teams, err := stackure.DirectoryTeams(r, stackure.DirectoryOptions{})
//
// Query matches a user's name, email and job title, or a team's name. Limit is
// the page size: 100 by default, 200 at most. Pass NextCursor as Cursor to get
// the next page; it's empty on the last one. Total is set on the first page
// when there are 10,000 matches or fewer. IDs returns only those IDs that can
// open the app, up to 200, to check or name people and teams you already store.
//
// DirectoryUsers and DirectoryTeams are authenticated by the request's session
// cookie, like ValidateSession, so call them from a route behind Auth. MCP
// bearer tokens are not accepted. A request without a valid session gets an
// "auth" error.
//
// # Closed organizations
//
// When an organization closes in Stackure, every app it used that another
// organization added is asked to delete what it stores for it and for the
// organizations under it. Register one function to do that:
//
//	stackure.OnOrgClosed(func(ctx context.Context, accountID string) error {
//	    return db.DeleteOrg(ctx, accountID)
//	})
//
// accountID is the closed organization's ID, the same value as
// User.AccountID. There is no scheduled job, endpoint or setting to add.
// Stackure tells the app at once with a signed POST to its registered URL, or
// its MCP URL, that says only that closures wait. Auth and MCP check the
// signature and answer it before your code and before any session check. The
// SDK also checks once when OnOrgClosed is called, and Stackure reports waiting
// closures on the session checks the SDK already makes. The SDK then runs the
// function once for each closed organization and tells Stackure each one is
// done when the function returns nil.
//
// Put Auth and MCP outside any middleware that turns away a POST from another
// site, such as a CSRF check, as the sign-in handoff needs too. Let a POST with
// a Stackure-Signature header through a firewall or bot filter in front of the
// app. If one can't get through, Stackure tries again for about 7 days, and the
// next session check still delivers.
//
// The function must be safe to repeat and to overlap: the same organization can
// arrive again, for example when the app stops between deleting and telling
// Stackure, and 2 copies of the app can delete it at the same time. It must also
// succeed when there is nothing left to delete. When it returns an error or
// panics, the SDK logs it, goes on to the next organization, and tries that one
// again when Stackure next tells it or on a later check, at least 5 minutes
// later. When it still runs after 5 minutes, the SDK logs that, goes on to the
// next organization, and tells Stackure when it ends. Stackure keeps each one
// waiting for 1 year.
//
// Stackure's POST is answered when the deletes are done. Stackure waits 1 minute
// for the answer, and a delete carries on after that for as long as the process
// runs. Some hosts, such as serverless ones, stop a process once it has
// answered or its caller has hung up, or end a request sooner. There, hand a
// delete that can take longer to the host's own background job, or do it in
// steps that are safe to repeat and return an error until all are done.
//
// Until OnOrgClosed is registered, the SDK logs once that closed
// organizations are waiting, and the app's page in Stackure shows how many.
// Only the app secret receives closed organizations; the development secret
// never does.
//
// # Configuration
//
// The SDK reads STACKURE_APP_ID, STACKURE_APP_SECRET and STACKURE_BASE_URL
// once, on its first call, and keeps them until the process exits. Restart the
// app after changing them.
//
// STACKURE_APP_ID must be set to the app's UUID shown on the app page in
// Stackure. Every call except Logout needs it and fails with a "validation"
// error when it is unset or not a valid UUID.
//
// STACKURE_APP_SECRET must be set to the app secret shown when the app was
// registered (or last rotated) in Stackure. It is sent as the X-App-Secret
// header on every call, and every call fails with a "validation" error when it
// is unset, except Logout's sign-out call: that call carries the session token
// and sends the secret only when it is set.
//
// STACKURE_BASE_URL must be set to your region's address,
// https://eu.stackure.com or https://us.stackure.com. Every call goes there,
// and every call fails with a "validation" error when it is unset, isn't an
// https URL or has a query or fragment. http is accepted only on localhost or
// 127.0.0.1. A trailing "/" is dropped.
//
// Every SDK call has one 2-second deadline covering connect, headers, body and
// any retry. Only reads are retried, once and on a new connection: a session
// check or directory call with no full answer in half of that time is tried
// again at once for the time left, and one that gets a 5xx response or a
// connection failure (refused, reset, DNS, TLS) is tried again after 500 ms,
// if more than 500 ms of the deadline remain. Calls that change something are
// never retried: sending a magic link, the localhost sign-in code swap,
// sign-out and the closed organizations check. A call still unanswered at the
// deadline, even while reading the body, surfaces as a "timeout" error.
// Redirects are not followed; a 3xx response surfaces as a "network" error.
//
// The SDK sends through http.DefaultTransport. After a call hangs or is
// retried, it moves to its own copy with new connections. If the app replaced
// http.DefaultTransport with its own http.RoundTripper, only the retry goes
// around it, and later calls use it again.
//
// # Errors
//
// All errors returned from this package are *StackureError. Inspect the
// Code field to branch on category:
//
//	var se *stackure.StackureError
//	if errors.As(err, &se) {
//	    // se.Code is one of: "validation", "auth", "forbidden", "timeout", "network"
//	}
//
// # Releases
//
// Releases are tagged v1.YYYYMMDD.N from a clean checkout of main once every
// check passes. Each tag is signed with Stackure's release key, and Go's
// checksum database pins the module to it. Releases up to December 2, 2026
// have a source archive signed with cosign and a GitHub build-provenance
// attestation instead.
package stackure
