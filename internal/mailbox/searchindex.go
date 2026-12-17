package mailbox

// The search index answers SEARCH without reading message bodies.
//
// Each message summary also stores the decoded From, To, Cc, Bcc and
// Subject header values, matched as case-insensitive substrings as IMAP
// specifies, and a text search vector of the readable body text (text/plain
// parts, and text/html with markup removed). BODY and TEXT match words by
// prefix against that vector, which is what users expect from a search box
// and what other indexed IMAP servers do; a literal substring scan of every
// body cannot scale. A pattern with no searchable words (punctuation only)
// still falls back to scanning bodies, and so does mail indexed before
// this existed until the backfill reaches it.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-message"
	"github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"
)

// maxIndexedText bounds the body text indexed per message. Postgres caps a
// tsvector at 1 MiB, and the start of a message is what people search for.
const maxIndexedText = 256 << 10

// indexedHeaders are the header fields with their own index column.
var indexedHeaders = map[string]string{
	"from": "hdr_from", "to": "hdr_to", "cc": "hdr_cc", "bcc": "hdr_bcc", "subject": "hdr_subject",
	// The webmail's has:attachment searches Content-Type for multipart/mixed.
	"content-type": "hdr_content_type",
}

// idHeaders are the Message-ID fields, indexed like indexedHeaders. The
// webmail finds an open message's conversation by searching them, in the
// folder and in Sent and Archive, on every open; scanning a 3,300-message
// inbox for that took about 400 ms. Their columns came later than the
// others, so a row's columns stay NULL until the backfill fills them from its
// stored header block, and until then the row is matched by scanning.
var idHeaders = map[string]string{
	"message-id": "hdr_message_id", "references": "hdr_references", "in-reply-to": "hdr_in_reply_to",
}

// headerColumn is the index column for a header field, if it has one.
func headerColumn(field string) (col string, isID, ok bool) {
	field = strings.ToLower(field)
	if col, ok := indexedHeaders[field]; ok {
		return col, false, true
	}
	col, ok = idHeaders[field]
	return col, true, ok
}

// searchText is what a message contributes to the index. It isn't part of
// the stored summary data (gob skips unexported fields).
type searchText struct {
	headers map[string]string // lower-case field name to decoded values
	body    string
}

func indexHeaders(h textproto.Header) map[string]string {
	mh := mail.Header{Header: message.Header{Header: h}}
	out := map[string]string{}
	for _, set := range []map[string]string{indexedHeaders, idHeaders} {
		for field := range set {
			var vals []string
			fields := mh.FieldsByKey(field)
			for fields.Next() {
				v, err := fields.Text()
				if err != nil {
					v = fields.Value()
				}
				vals = append(vals, v)
			}
			out[field] = strings.ToLower(strings.Join(vals, "\n"))
		}
	}
	return out
}

// bodyText extracts the readable text of a message, up to maxIndexedText.
func bodyText(raw []byte) string {
	e, err := message.Read(bytes.NewReader(raw))
	if e == nil || (err != nil && !message.IsUnknownCharset(err)) {
		return ""
	}
	var b strings.Builder
	collectText(e, &b, 0)
	return b.String()
}

var tagRE = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>|<[^>]*>`)

func collectText(e *message.Entity, b *strings.Builder, depth int) {
	if depth > 32 || b.Len() >= maxIndexedText {
		return
	}
	if mr := e.MultipartReader(); mr != nil {
		for {
			part, err := mr.NextPart()
			if err != nil {
				return
			}
			collectText(part, b, depth+1)
		}
	}
	ct, _, _ := e.Header.ContentType()
	if disp, _, _ := e.Header.ContentDisposition(); disp == "attachment" {
		return
	}
	if ct != "text/plain" && ct != "text/html" && ct != "" {
		return
	}
	data, err := io.ReadAll(io.LimitReader(e.Body, int64(maxIndexedText-b.Len())*4))
	if err != nil && len(data) == 0 {
		return
	}
	text := string(data)
	if ct == "text/html" {
		text = html.UnescapeString(tagRE.ReplaceAllString(text, " "))
	}
	text = strings.ToValidUTF8(text, " ")
	if room := maxIndexedText - b.Len(); len(text) > room {
		text = text[:room]
	}
	b.WriteString(text)
	b.WriteByte('\n')
}

// tsPrefixQuery turns a search pattern into a tsquery matching every word
// as a prefix, or "" when the pattern has no letters or digits. Only
// letters and digits reach the query, so no input can change its syntax.
func tsPrefixQuery(pattern string) string {
	words := strings.FieldsFunc(strings.ToLower(pattern), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	if len(words) == 0 || len(words) > 32 {
		return ""
	}
	for i, w := range words {
		words[i] = w + ":*"
	}
	return strings.Join(words, " & ")
}

// likePattern escapes a substring for ILIKE.
func likePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.ToLower(s)) + "%"
}

// leafQuery is one condition on the summary row; a leaf's matches are the
// union of its queries.
type leafQuery struct {
	cond string
	args []any
}

// indexHits are the index's answers for the leaves of one SEARCH.
type indexHits struct {
	// leaves maps a leaf key to the UIDs it matched.
	leaves map[string]map[uint32]bool
	// unindexed holds UIDs whose summary predates the index; leaves are
	// evaluated by scanning for those.
	unindexed map[uint32]bool
}

func headerLeafKey(field, value string) string {
	return "h\x00" + strings.ToLower(field) + "\x00" + value
}
func bodyLeafKey(pattern string, text bool) string {
	if text {
		return "t\x00" + pattern
	}
	return "b\x00" + pattern
}

// collectLeaves lists the leaves of a criteria tree that the index can
// answer.
func collectLeaves(c *imap.SearchCriteria, out map[string]func() []leafQuery) {
	for _, f := range c.Header {
		col, isID, ok := headerColumn(f.Key)
		// An empty value asks whether the field is present, which an ILIKE
		// on the joined values can't tell; the scan answers it.
		if !ok || (isID && f.Value == "") {
			continue
		}
		value := f.Value
		out[headerLeafKey(f.Key, value)] = func() []leafQuery {
			return []leafQuery{{"s." + col + ` ILIKE $3`, []any{likePattern(value)}}}
		}
	}
	for _, p := range c.Body {
		if q := tsPrefixQuery(p); q != "" {
			out[bodyLeafKey(p, false)] = func() []leafQuery {
				return []leafQuery{{`s.body_tsv @@ to_tsquery('simple',$3)`, []any{q}}}
			}
		}
	}
	for _, p := range c.Text {
		q := tsPrefixQuery(p)
		if q == "" {
			continue
		}
		like := likePattern(p)
		out[bodyLeafKey(p, true)] = func() []leafQuery {
			// TEXT covers the header too; the indexed fields stand in for it.
			// Two queries rather than one OR, so the body one can use its
			// GIN index.
			return []leafQuery{
				{`s.body_tsv @@ to_tsquery('simple',$3)`, []any{q}},
				{`(s.hdr_from ILIKE $3 OR s.hdr_to ILIKE $3 OR s.hdr_cc ILIKE $3 OR s.hdr_subject ILIKE $3)`, []any{like}},
			}
		}
	}
	for i := range c.Not {
		collectLeaves(&c.Not[i], out)
	}
	for i := range c.Or {
		collectLeaves(&c.Or[i][0], out)
		collectLeaves(&c.Or[i][1], out)
	}
}

// searchIndex runs the index queries for a criteria tree over one folder.
// It returns nil when no leaf can use the index.
func (e *Engine) searchIndex(ctx context.Context, folder int64, c *imap.SearchCriteria) (*indexHits, error) {
	leaves := map[string]func() []leafQuery{}
	collectLeaves(c, leaves)
	if len(leaves) == 0 {
		return nil, nil
	}
	hits := &indexHits{leaves: map[string]map[uint32]bool{}, unindexed: map[uint32]bool{}}
	rows, err := e.DB.QueryContext(ctx, `SELECT m.uid FROM mailbox_messages m LEFT JOIN mailbox_summaries s ON s.body=m.body AND s.version=$2
WHERE m.folder=$1 AND (s.body IS NULL OR ($3 AND s.hdr_message_id IS NULL))`, folder, summaryVersion, usesIDHeaders(leaves))
	if err != nil {
		return nil, err
	}
	if err := collectUIDs(rows, hits.unindexed); err != nil {
		return nil, err
	}
	// Header leaves are one ILIKE each over the folder's rows; a conversation
	// search has up to 36 of them, so they share one pass.
	var headerKeys []string
	for key := range leaves {
		if strings.HasPrefix(key, "h\x00") {
			headerKeys = append(headerKeys, key)
		}
	}
	if len(headerKeys) > 1 {
		if err := e.headerLeaves(ctx, folder, leaves, headerKeys, hits); err != nil {
			return nil, err
		}
	}
	for key, build := range leaves {
		if _, done := hits.leaves[key]; done {
			continue
		}
		set := map[uint32]bool{}
		for _, q := range build() {
			// #nosec G202 -- cond is one of the fixed fragments above; values are parameters
			rows, err := e.DB.QueryContext(ctx, `SELECT m.uid FROM mailbox_messages m JOIN mailbox_summaries s ON s.body=m.body AND s.version=$1
WHERE m.folder=$2 AND `+q.cond, append([]any{summaryVersion, folder}, q.args...)...)
			if err != nil {
				return nil, err
			}
			if err := collectUIDs(rows, set); err != nil {
				return nil, err
			}
		}
		hits.leaves[key] = set
	}
	return hits, nil
}

// headerLeaves answers several header leaves with one query, which returns
// each matching row with a column per leaf. Every header leaf is a single
// condition with its value as $3.
func (e *Engine) headerLeaves(ctx context.Context, folder int64, leaves map[string]func() []leafQuery, keys []string, hits *indexHits) error {
	conds := make([]string, len(keys))
	args := []any{summaryVersion, folder}
	for i, key := range keys {
		q := leaves[key]()[0]
		conds[i] = "COALESCE(" + strings.ReplaceAll(q.cond, "$3", fmt.Sprintf("$%d", 3+i)) + ",false)"
		args = append(args, q.args...)
		hits.leaves[key] = map[uint32]bool{}
	}
	// #nosec G202 -- conds are the fixed fragments of collectLeaves; values are parameters
	rows, err := e.DB.QueryContext(ctx, `SELECT m.uid,`+strings.Join(conds, ",")+` FROM mailbox_messages m
JOIN mailbox_summaries s ON s.body=m.body AND s.version=$1 WHERE m.folder=$2 AND (`+strings.Join(conds, " OR ")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	matched := make([]bool, len(keys))
	dest := make([]any, len(keys)+1)
	var uid uint32
	dest[0] = &uid
	for i := range matched {
		dest[i+1] = &matched[i]
	}
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		for i, key := range keys {
			if matched[i] {
				hits.leaves[key][uid] = true
			}
		}
	}
	return rows.Err()
}

// usesIDHeaders reports whether any leaf is answered from an idHeaders
// column, whose rows may not be filled yet.
func usesIDHeaders(leaves map[string]func() []leafQuery) bool {
	for key := range leaves {
		parts := strings.SplitN(key, "\x00", 3)
		if len(parts) == 3 && parts[0] == "h" {
			if _, ok := idHeaders[parts[1]]; ok {
				return true
			}
		}
	}
	return false
}

// idHeadersTodo lists summaries whose idHeaders columns aren't filled yet,
// from start onwards in key order, or before start when wrapped is set.
func (e *Engine) idHeadersTodo(ctx context.Context, wrapped bool, limit int, start string) ([]Message, error) {
	cmp := ">="
	if wrapped {
		cmp = "<"
	}
	// #nosec G202 -- cmp is one of two fixed operators
	rows, err := e.DB.QueryContext(ctx, `SELECT s.body,b.size,b.checksum FROM mailbox_summaries s JOIN mailbox_bodies b ON b.key=s.body
WHERE s.hdr_message_id IS NULL AND s.version=$1 AND s.body`+cmp+`$3 ORDER BY s.body LIMIT $2`, summaryVersion, limit, start)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.Body, &m.Size, &m.Checksum); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// BackfillIDHeaders fills the idHeaders columns of summaries stored before
// they existed, at most limit of them, and reports how many it filled. It
// reads the header block kept in the summary, so the body is fetched only
// for the rare message whose header was too large to keep.
func (e *Engine) BackfillIDHeaders(ctx context.Context, limit int) (int, error) {
	var seed [16]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return 0, err
	}
	start := hex.EncodeToString(seed[:])
	todo, err := e.idHeadersTodo(ctx, false, limit, start)
	if err != nil {
		return 0, err
	}
	if len(todo) < limit {
		more, err := e.idHeadersTodo(ctx, true, limit-len(todo), start)
		if err != nil {
			return 0, err
		}
		todo = append(todo, more...)
	}
	n := 0
	var errs []error
	for _, m := range todo {
		got, err := e.Summaries(ctx, []Message{m})
		if err != nil {
			return n, err
		}
		var block []byte
		if s := got[m.Body]; s != nil {
			block = s.Header
		}
		if block == nil {
			raw, err := e.Read(ctx, m)
			if err != nil && !errors.Is(err, ErrTooLarge) {
				errs = append(errs, fmt.Errorf("read %s: %w", m.Body, err))
				continue
			}
			block = raw
		}
		h, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(block)))
		if err != nil {
			h = textproto.Header{}
		}
		vals := indexHeaders(h)
		if _, err := e.DB.ExecContext(ctx, `UPDATE mailbox_summaries SET hdr_message_id=$2,hdr_references=$3,hdr_in_reply_to=$4
WHERE body=$1 AND hdr_message_id IS NULL`, m.Body, vals["message-id"], vals["references"], vals["in-reply-to"]); err != nil {
			return n, err
		}
		n++
	}
	return n, errors.Join(errs...)
}

func collectUIDs(rows interface {
	Next() bool
	Scan(...any) error
	Close() error
	Err() error
}, into map[uint32]bool) error {
	defer rows.Close()
	for rows.Next() {
		var u uint32
		if err := rows.Scan(&u); err != nil {
			return err
		}
		into[u] = true
	}
	return rows.Err()
}
