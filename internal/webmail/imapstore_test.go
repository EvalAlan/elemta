package webmail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/EvalAlan/elemta/internal/mailcategory"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
)

// startIMAP runs an in-memory IMAP server with one user and returns a config
// pointing at it.
func startIMAP(t *testing.T) Config {
	t.Helper()
	mem := imapmemserver.New()
	user := imapmemserver.NewUser("dana@example.com", "secret")
	for _, name := range []string{"INBOX", "Sent", "Trash", "Projects", "Projects/Northwind"} {
		if err := user.Create(name, nil); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}
	mem.AddUser(user)
	srv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return mem.NewSession(), nil, nil
		},
		Caps:         imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapIMAP4rev2: {}},
		InsecureAuth: true,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return Config{IMAPAddr: ln.Addr().String(), IMAPTLS: TLSModeNone, SubmissionAddr: "127.0.0.1:1"}.WithDefaults()
}

func testMessage(i int, subject string) []byte {
	return []byte(fmt.Sprintf("From: Priya Shah <priya@northwind.example>\r\nTo: dana@example.com\r\nSubject: %s\r\nDate: Mon, 19 Oct 2026 09:%02d:00 +0000\r\nMessage-Id: <m%d@northwind.example>\r\n\r\nBody number %d.\r\n", subject, i, i, i))
}

func dialTest(t *testing.T, cfg Config) *imapStore {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := dialIMAP(ctx, cfg, "dana@example.com", "secret")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func appendTo(t *testing.T, st *imapStore, folder string, raw []byte) {
	t.Helper()
	cmd := st.c.Append(folder, int64(len(raw)), nil)
	if _, err := bytes.NewReader(raw).WriteTo(cmd); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestIMAPStoreLoginFailure(t *testing.T) {
	cfg := startIMAP(t)
	_, err := dialIMAP(context.Background(), cfg, "dana@example.com", "wrong")
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("err = %v, want ErrAuthFailed", err)
	}
}

func TestIMAPStoreFoldersAndPaging(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	for i := 1; i <= 7; i++ {
		appendTo(t, st, "INBOX", testMessage(i, fmt.Sprintf("Message %d", i)))
	}

	folders, err := st.Folders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if folders[0].Name != "INBOX" || folders[0].Role != RoleInbox || folders[0].Total != 7 || folders[0].Unread != 7 {
		t.Fatalf("first folder = %+v, want INBOX with 7 unread", folders[0])
	}
	// Shown as people say it, though IMAP names it INBOX.
	if folders[0].Display != "Inbox" {
		t.Errorf("INBOX is shown as %q, want Inbox", folders[0].Display)
	}
	var sub *Folder
	for i := range folders {
		if folders[i].Name == "Projects/Northwind" {
			sub = &folders[i]
		}
	}
	if sub == nil || sub.Display != "Northwind" || sub.Depth != 1 {
		t.Fatalf("nested folder = %+v", sub)
	}

	p, err := st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 3})
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 7 || p.Pages() != 3 || len(p.Messages) != 3 || p.Messages[0].Subject != "Message 7" {
		t.Fatalf("page 1 = total %d pages %d first %+v", p.Total, p.Pages(), p.Messages)
	}
	p, err = st.List(ctx, "INBOX", ListQuery{Page: 3, PageSize: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Messages) != 1 || p.Messages[0].Subject != "Message 1" {
		t.Fatalf("last page = %+v", p.Messages)
	}
	if got := p.Messages[0].From; len(got) != 1 || got[0].Email != "priya@northwind.example" || got[0].Name != "Priya Shah" {
		t.Fatalf("from = %+v", got)
	}

	p, err = st.List(ctx, "INBOX", ListQuery{Text: "number 4", Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if p.Total != 1 || p.Messages[0].Subject != "Message 4" {
		t.Fatalf("search = %+v", p)
	}
}

func TestIMAPStoreReadFlagMoveDelete(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	appendTo(t, st, "INBOX", testMessage(1, "Hello"))
	p, err := st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	uid := p.Messages[0].UID

	raw, err := st.Raw(ctx, "INBOX", uid, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Body number 1.") {
		t.Fatalf("raw = %q", raw)
	}
	if _, err := st.Raw(ctx, "INBOX", uid, 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("small limit err = %v, want ErrTooLarge", err)
	}
	if _, err := st.Raw(ctx, "INBOX", uid+100, 1<<20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing uid err = %v, want ErrNotFound", err)
	}
	// Raw peeks; reading must not have marked it.
	p, _ = st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if p.Messages[0].Seen {
		t.Fatal("Raw marked the message seen")
	}
	if err := st.SetFlags(ctx, "INBOX", []uint32{uid}, []string{FlagSeen}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFlags(ctx, "INBOX", []uint32{uid}, []string{FlagFlagged}, true); err != nil {
		t.Fatal(err)
	}
	p, _ = st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if !p.Messages[0].Seen || !p.Messages[0].Flagged {
		t.Fatalf("flags = %+v", p.Messages[0])
	}

	movedTo, err := st.Move(ctx, "INBOX", []uint32{uid}, "Projects")
	if err != nil {
		t.Fatal(err)
	}
	p, _ = st.List(ctx, "Projects", ListQuery{Page: 1, PageSize: 10})
	if len(p.Messages) != 1 {
		t.Fatalf("Projects after move = %+v", p.Messages)
	}
	// The UIDs in the destination, from COPYUID, are what Undo moves back.
	if len(movedTo) != 1 || movedTo[0] != p.Messages[0].UID {
		t.Fatalf("Move reported %v, the message is UID %d in Projects", movedTo, p.Messages[0].UID)
	}

	// Delete outside Trash moves to Trash; inside Trash it's permanent.
	if err := st.Delete(ctx, "Projects", []uint32{p.Messages[0].UID}); err != nil {
		t.Fatal(err)
	}
	trash, _ := st.List(ctx, "Trash", ListQuery{Page: 1, PageSize: 10})
	if len(trash.Messages) != 1 {
		t.Fatalf("Trash = %+v", trash.Messages)
	}
	if err := st.Delete(ctx, "Trash", []uint32{trash.Messages[0].UID}); err != nil {
		t.Fatal(err)
	}
	trash, _ = st.List(ctx, "Trash", ListQuery{Page: 1, PageSize: 10})
	if len(trash.Messages) != 0 {
		t.Fatalf("Trash after permanent delete = %+v", trash.Messages)
	}
}

func TestIMAPStoreAppendCreatesRoleFolder(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	if _, err := st.Append(ctx, RoleSent, testMessage(1, "Sent copy"), true, false); err != nil {
		t.Fatal(err)
	}
	// There is no Drafts folder yet; Append must create it.
	draftUID, err := st.Append(ctx, RoleDrafts, testMessage(2, "Draft"), true, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.List(ctx, "Drafts", ListQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Messages) != 1 || !p.Messages[0].Draft || !p.Messages[0].Seen {
		t.Fatalf("Drafts = %+v", p.Messages)
	}
	// APPENDUID: undo send finds its draft by this.
	if draftUID != p.Messages[0].UID {
		t.Errorf("Append reported UID %d, the draft is %d", draftUID, p.Messages[0].UID)
	}
	p, _ = st.List(ctx, "Sent", ListQuery{Page: 1, PageSize: 10})
	if len(p.Messages) != 1 || p.Messages[0].Subject != "Sent copy" {
		t.Fatalf("Sent = %+v", p.Messages)
	}
}

func TestRoleOf(t *testing.T) {
	cases := []struct {
		name  string
		attrs []imap.MailboxAttr
		want  Role
	}{
		{"inbox", nil, RoleInbox},
		{"Gesendet", []imap.MailboxAttr{imap.MailboxAttrSent}, RoleSent},
		{"Deleted Items", nil, RoleTrash},
		{"Spam", nil, RoleJunk},
		{"Projects", nil, RoleNone},
	}
	for _, c := range cases {
		if got := roleOf(c.name, c.attrs); got != c.want {
			t.Errorf("roleOf(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestIMAPObjectStore(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()

	objs, err := st.Objects(ctx, CollContacts)
	if err != nil || len(objs) != 0 {
		t.Fatalf("empty collection = %v, %v", objs, err)
	}
	if err := st.PutObject(ctx, CollContacts, Object{ID: "a", Title: "Priya", ContentType: "text/vcard", Data: []byte("v1 ✓\r\n")}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutObject(ctx, CollContacts, Object{ID: "b", ContentType: "text/vcard", Data: []byte("other")}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutObject(ctx, CollContacts, Object{ID: "a", Title: "Priya", ContentType: "text/vcard", Data: []byte("v2")}); err != nil {
		t.Fatal(err)
	}
	objs, err = st.Objects(ctx, CollContacts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, o := range objs {
		got[o.ID] = string(o.Data)
	}
	if len(objs) != 2 || got["a"] != "v2" || got["b"] != "other" {
		t.Fatalf("objects = %v", got)
	}
	if err := st.DeleteObject(ctx, CollContacts, "b"); err != nil {
		t.Fatal(err)
	}
	if objs, _ = st.Objects(ctx, CollContacts); len(objs) != 1 {
		t.Fatalf("after delete = %+v", objs)
	}
	// A long, odd ID round-trips through its hashed form.
	long := strings.Repeat("x", 300) + "\r\nInjected: header"
	if err := st.PutObject(ctx, CollContacts, Object{ID: long, Data: []byte("z")}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteObject(ctx, CollContacts, long); err != nil {
		t.Fatal(err)
	}
	if objs, _ = st.Objects(ctx, CollContacts); len(objs) != 1 {
		t.Fatalf("hashed id not deleted: %+v", objs)
	}
	// The object folder stays out of the mail folder tree.
	folders, _ := st.Folders(ctx)
	for _, f := range folders {
		if f.Name == "Contacts" {
			t.Fatal("Contacts folder listed as mail")
		}
	}
}

func TestIMAPStoreFolderManagementAndTags(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	if err := st.CreateFolder(ctx, "Receipts"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateFolder(ctx, "Receipts"); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate create = %v", err)
	}
	appendTo(t, st, "Receipts", testMessage(1, "Invoice"))
	if err := st.RenameFolder(ctx, "Receipts", "Bills"); err != nil {
		t.Fatal(err)
	}
	p, err := st.List(ctx, "Bills", ListQuery{Page: 1, PageSize: 10})
	if err != nil || len(p.Messages) != 1 {
		t.Fatalf("renamed folder = %+v, %v", p, err)
	}
	uid := p.Messages[0].UID
	if err := st.SetFlags(ctx, "Bills", []uint32{uid}, []string{"invoices", FlagFlagged}, true); err != nil {
		t.Fatal(err)
	}
	p, _ = st.List(ctx, "Bills", ListQuery{Tag: "invoices", Page: 1, PageSize: 10})
	if len(p.Messages) != 1 || len(p.Messages[0].Tags) != 1 || p.Messages[0].Tags[0] != "invoices" || !p.Messages[0].Flagged {
		t.Fatalf("tagged = %+v", p.Messages)
	}
	if err := st.EmptyFolder(ctx, "Bills"); err != nil {
		t.Fatal(err)
	}
	if p, _ = st.List(ctx, "Bills", ListQuery{Page: 1, PageSize: 10}); p.Total != 0 {
		t.Fatalf("after empty = %+v", p)
	}
	if err := st.DeleteFolder(ctx, "Bills"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.List(ctx, "Bills", ListQuery{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted folder list = %v", err)
	}
}

func TestPageRange(t *testing.T) {
	cases := []struct {
		total, page, size, lo, hi int
		oldest                    bool
	}{
		{7, 1, 3, 5, 7, false}, {7, 3, 3, 1, 1, false}, {7, 1, 3, 1, 3, true}, {7, 3, 3, 7, 7, true}, {0, 1, 3, 1, 0, false},
	}
	for _, c := range cases {
		lo, hi := pageRange(c.total, c.page, c.size, c.oldest)
		if lo != c.lo || hi != c.hi {
			t.Errorf("pageRange(%d,%d,%d,%v) = %d,%d want %d,%d", c.total, c.page, c.size, c.oldest, lo, hi, c.lo, c.hi)
		}
	}
}

func TestIMAPStoreEnsureFolders(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	// The test account has INBOX, Sent and Trash; Drafts and Junk are missing.
	if err := st.EnsureFolders(ctx, defaultFolderRoles); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureFolders(ctx, defaultFolderRoles); err != nil {
		t.Fatalf("second run: %v", err)
	}
	folders, _ := st.Folders(ctx)
	roles := map[Role]int{}
	for _, f := range folders {
		roles[f.Role]++
	}
	for _, r := range defaultFolderRoles {
		if roles[r] != 1 {
			t.Errorf("role %s: %d folders", r, roles[r])
		}
	}
}

func TestIMAPStoreMarkAllRead(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		appendTo(t, st, "INBOX", testMessage(i, "m"))
	}
	if err := st.MarkAllRead(ctx, "INBOX", ""); err != nil {
		t.Fatal(err)
	}
	p, _ := st.List(ctx, "INBOX", ListQuery{Unread: true, Page: 1, PageSize: 10})
	if p.Total != 0 {
		t.Fatalf("unread after mark all read = %d", p.Total)
	}
}

// Marking one inbox tab read leaves the other tabs' unread mail alone.
func TestIMAPStoreMarkTabRead(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		appendTo(t, st, "INBOX", testMessage(i, "m"))
	}
	p, err := st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if err != nil || len(p.Messages) != 3 {
		t.Fatalf("list: %v %d", err, len(p.Messages))
	}
	promo := p.Messages[0].UID
	if err := st.SetFlags(ctx, "INBOX", []uint32{promo}, []string{mailcategory.Promotions.Keyword()}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkAllRead(ctx, "INBOX", "promotions"); err != nil {
		t.Fatal(err)
	}
	unread, err := st.CategoryUnread(ctx, "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	if unread["promotions"] != 0 || unread["primary"] != 2 {
		t.Fatalf("unread after marking Promotions read: %v", unread)
	}
	if err := st.MarkAllRead(ctx, "INBOX", "primary"); err != nil {
		t.Fatal(err)
	}
	if unread, _ = st.CategoryUnread(ctx, "INBOX"); unread["primary"] != 0 {
		t.Fatalf("unread after marking Primary read: %v", unread)
	}
}

// Tab unread counts match each tab's own search: read mail doesn't count,
// a message counts in every tab whose keyword it has (in any case), and in
// Primary only when it has none.
func TestIMAPStoreCategoryUnread(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	if unread, err := st.CategoryUnread(ctx, "INBOX"); err != nil || len(unread) != len(mailcategory.All) || unread["primary"] != 0 {
		t.Fatalf("empty inbox: %v %v", unread, err)
	}
	for i := 1; i <= 5; i++ {
		appendTo(t, st, "INBOX", testMessage(i, "m"))
	}
	p, err := st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if err != nil || len(p.Messages) != 5 {
		t.Fatalf("list: %v %d", err, len(p.Messages))
	}
	u := func(i int) []uint32 { return []uint32{p.Messages[i].UID} }
	set := func(uids []uint32, flags ...string) {
		t.Helper()
		if err := st.SetFlags(ctx, "INBOX", uids, flags, true); err != nil {
			t.Fatal(err)
		}
	}
	set(u(0), mailcategory.Promotions.Keyword())
	set(u(1), strings.ToUpper(mailcategory.Social.Keyword()), mailcategory.Updates.Keyword())
	set(u(2), mailcategory.Promotions.Keyword(), FlagSeen)
	set(u(3), FlagSeen)
	unread, err := st.CategoryUnread(ctx, "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"primary": 1, "social": 1, "promotions": 1, "updates": 1, "forums": 0}
	for k, v := range want {
		if unread[k] != v {
			t.Errorf("unread = %v, want %v", unread, want)
			break
		}
	}
}

func TestIMAPStoreListThreads(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	appendTo(t, st, "INBOX", []byte("From: a@example.com\r\nSubject: Plan\r\nMessage-Id: <p1@x>\r\nDate: Mon, 19 Oct 2026 09:00:00 +0000\r\n\r\none\r\n"))
	appendTo(t, st, "INBOX", []byte("From: b@example.com\r\nSubject: Other\r\nMessage-Id: <o1@x>\r\nDate: Mon, 19 Oct 2026 09:05:00 +0000\r\n\r\nx\r\n"))
	appendTo(t, st, "INBOX", []byte("From: b@example.com\r\nSubject: Re: Plan\r\nMessage-Id: <p2@x>\r\nIn-Reply-To: <p1@x>\r\nReferences: <p1@x>\r\nDate: Mon, 19 Oct 2026 09:10:00 +0000\r\n\r\ntwo\r\n"))
	tp, err := st.ListThreads(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	// The in-memory test server has no THREAD; each message stands alone,
	// newest first. (Dovecot's REFERENCES threading is checked on the stack.)
	if tp.Total < 2 || tp.Conversations[0].Latest.Subject != "Re: Plan" || tp.Conversations[0].Subject != "Plan" {
		t.Fatalf("threads = %+v", tp)
	}
}

func TestBaseSubject(t *testing.T) {
	for in, want := range map[string]string{"Re: Plan": "Plan", "RE: Fwd: AW: Plan": "Plan", "Re[2]: Plan": "Plan", "Plan": "Plan", "Rebate": "Rebate"} {
		if got := baseSubject(in); got != want {
			t.Errorf("baseSubject(%q) = %q", in, got)
		}
	}
}

// TestIMAPStoreSchedulingMethod pins that the list finds an invitation reply
// from the body structure alone, and that marking it done round-trips as a
// keyword the UI doesn't show as a tag.
func TestIMAPStoreSchedulingMethod(t *testing.T) {
	cfg := startIMAP(t)
	st := dialTest(t, cfg)
	ctx := context.Background()
	appendTo(t, st, "INBOX", guestReply("priya@northwind.example", "priya@northwind.example", "ACCEPTED", "e1@example.com"))
	appendTo(t, st, "INBOX", testMessage(2, "Plain"))
	p, err := st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string]string{}
	var replyUID uint32
	for _, m := range p.Messages {
		methods[m.Subject] = m.Scheduling
		if m.Scheduling == "REPLY" {
			replyUID = m.UID
		}
	}
	if methods["Accepted: Kickoff"] != "REPLY" || methods["Plain"] != "" {
		t.Fatalf("scheduling methods = %v", methods)
	}
	if err := st.SetFlags(ctx, "INBOX", []uint32{replyUID}, []string{FlagSchedulingDone}, true); err != nil {
		t.Fatal(err)
	}
	p, _ = st.List(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	for _, m := range p.Messages {
		if m.UID == replyUID && (!m.SchedulingDone || len(m.Tags) != 0) {
			t.Fatalf("after marking: done=%v tags=%v", m.SchedulingDone, m.Tags)
		}
	}
	tp, err := st.ListThreads(ctx, "INBOX", ListQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range tp.Conversations {
		for _, m := range c.Messages {
			found = found || m.Scheduling == "REPLY" && m.SchedulingDone
		}
	}
	if !found {
		t.Error("conversation list lost the scheduling fields")
	}
}

func TestIMAPStoreBulkMessagesAndUIDsFrom(t *testing.T) {
	st := dialTest(t, startIMAP(t))
	ctx := context.Background()
	appendTo(t, st, "INBOX", testMessage(1, "Ordinary"))
	appendTo(t, st, "INBOX", []byte(newsletter("<https://shop.example/u>", "List-Unsubscribe=One-Click", "dkim=pass")))
	appendTo(t, st, "INBOX", []byte(strings.Replace(newsletter("", "", ""), "news@shop.example", "news@shop.example.evil", 1)))

	got, err := st.BulkMessages(ctx, "INBOX", 100)
	if err != nil {
		t.Fatal(err)
	}
	// The third has only List-Id, which counts too.
	if len(got) != 2 || got[0].From.Email != "news@shop.example" || got[0].ListUnsubscribePost == "" || got[0].Date.IsZero() || got[1].ListID == "" {
		t.Fatalf("bulk = %+v", got)
	}
	if got, _ := st.BulkMessages(ctx, "INBOX", 1); len(got) != 1 || got[0].From.Email != "news@shop.example.evil" {
		t.Fatalf("limit keeps the newest: %+v", got)
	}
	uids, err := st.UIDsFrom(ctx, "INBOX", "News@Shop.example")
	if err != nil {
		t.Fatal(err)
	}
	if len(uids) != 1 || uids[0] != got[0].UID {
		t.Fatalf("UIDsFrom = %v (exact sender only)", uids)
	}
}
