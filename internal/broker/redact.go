package broker

import "regexp"

// sandboxUser matches the SSH user of a Munito sandbox, sbh_<id>.<expiry>.<mac>, and the host after it. The user is
// the whole credential of the session: anyone who has it opens the sandbox until the expiry.
var sandboxUser = regexp.MustCompile(`sbh_([0-9a-z]+)\.[0-9]+\.[A-Za-z0-9_-]+(@[A-Za-z0-9.-]+)?`)

// Redact replaces each SSH credential of a Munito sandbox in a text with the ID of its sandbox, sbx_<id>. The broker
// keeps the raw target in memory for SSH, and redacts each text that leaves it: a view, a question, an audit record,
// a log line or an error.
func Redact(s string) string {
	return sandboxUser.ReplaceAllString(s, "sbx_$1")
}
