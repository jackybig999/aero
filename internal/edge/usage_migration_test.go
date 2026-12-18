// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Aero AI System

package edge

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 2.0.x 的 usage.db（v2）：有 seq 空洞（被清理过）、清理水位、当前周期累计。返回仍然打开的句柄——WAL 里的内容尚未检查点，
// 迁移必须读到它们（用 VACUUM INTO 取一致快照，而不是只复制主文件）。
func writeLegacyUsageDB(t *testing.T, dir string, v1 bool) *sql.DB {
	t.Helper()
	path := filepath.Join(dir, "usage.db")
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	stmts := []string{
		`CREATE TABLE usage (uid TEXT NOT NULL, iss TEXT NOT NULL, period_start INTEGER NOT NULL, bytes_up INTEGER NOT NULL CHECK (bytes_up >= 0),
			bytes_down INTEGER NOT NULL CHECK (bytes_down >= 0), seq INTEGER NOT NULL UNIQUE, PRIMARY KEY (uid, period_start))`,
		`CREATE TABLE usage_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)`,
		`INSERT INTO usage VALUES ('user_alice01','sub',3600,100,200,3), ('user_alice01','sub',7200,5,5,7), ('edge_bob00001','edge',3600,1,2,5), ('user_carol01','sub',10800,9,9,8)`,
		`INSERT INTO usage_meta VALUES ('pruned_below', 2)`,
	}
	ver := 1
	if !v1 {
		stmts = append(stmts,
			`CREATE TABLE period_usage (uid TEXT PRIMARY KEY, window_start INTEGER NOT NULL, bytes INTEGER NOT NULL)`,
			`INSERT INTO period_usage VALUES ('user_alice01', 3600, 305), ('edge_bob00001', 3600, 3)`)
		ver = 2
	}
	stmts = append(stmts, fmt.Sprintf(`PRAGMA user_version = %d`, ver))
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return db
}

func dumpMetering(t *testing.T, db *sql.DB) string {
	t.Helper()
	var sb strings.Builder
	for _, q := range []string{
		`SELECT uid, iss, period_start, bytes_up, bytes_down, seq FROM usage ORDER BY seq`,
		`SELECT k, v FROM usage_meta ORDER BY k`,
		`SELECT uid, window_start, bytes FROM period_usage ORDER BY uid`,
	} {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&sb, "%v;", vals)
		}
		_ = rows.Close()
		sb.WriteString("|")
	}
	return sb.String()
}

func TestUsageMigrationPreservesSeqCursorAndPrunedWatermark(t *testing.T) {
	dir := t.TempDir()
	old := writeLegacyUsageDB(t, dir, false)
	want := dumpMetering(t, old)

	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("open after legacy usage.db: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := dumpMetering(t, m.store.db); got != want {
		t.Fatalf("metering tables differ after migration\n got: %s\nwant: %s", got, want)
	}
	// 旧文件已归档（可打开、内容一致）并从原位置移走
	for _, f := range []string{"usage.db", "usage.db-wal", "usage.db-shm"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			t.Fatalf("%s still in place after migration: %v", f, err)
		}
	}
	arch, _ := filepath.Glob(filepath.Join(dir, "archive", "pre-2.1.0-usage-*", "usage.db"))
	if len(arch) != 1 {
		t.Fatalf("archives = %v, want 1", arch)
	}
	if st, _ := os.Stat(arch[0]); st.Mode().Perm() != 0o600 {
		t.Fatalf("archive mode %v, want 0600", st.Mode().Perm())
	}
	adb, err := sql.Open("sqlite", "file:"+url.PathEscape(arch[0])+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	if got := dumpMetering(t, adb); got != want {
		t.Fatalf("archived copy differs\n got: %s\nwant: %s", got, want)
	}

	// 中台的游标语义不变：游标 = 已拉到的最大 seq
	now := time.Date(2026, 12, 18, 10, 30, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	if recs, next, err := m.Page("8", 10); err != nil || len(recs) != 0 || next != "8" {
		t.Fatalf("cursor at old max seq: recs=%v next=%q err=%v (nothing must be re-delivered)", recs, next, err)
	}
	if recs, _, err := m.Page("5", 10); err != nil || len(recs) != 2 || recs[0].Seq != 7 || recs[1].Seq != 8 {
		t.Fatalf("cursor 5: %+v %v", recs, err)
	}
	if _, _, err := m.Page("1", 10); !errors.Is(err, ErrUsageCursorExpired) { // 水位 2：更早的游标仍须重读
		t.Fatalf("cursor below pruned watermark: err=%v, want ErrUsageCursorExpired", err)
	}
	// 迁移后新的计量记录接着最大 seq 往后（不复用、不回退）
	m.CellFor("user_alice01", "sub").Add(10, 20)
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	recs, _, err := m.Page("8", 10)
	if err != nil || len(recs) != 1 || recs[0].Seq != 9 || recs[0].UID != "user_alice01" {
		t.Fatalf("first record after migration: %+v %v (want seq 9)", recs, err)
	}
	// 当前周期累计也在：硬限不会因迁移清零
	if err := m.SyncPeriods(map[string]int64{"user_alice01": 3600, "edge_bob00001": 3600}); err != nil {
		t.Fatal(err)
	}
	if n, ok, _ := m.PeriodUsed("edge_bob00001"); !ok || n != 3 {
		t.Fatalf("period usage lost: %d %v", n, ok)
	}

	// 重启：不重复导入、不再出现归档
	_ = m.Close()
	m2, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	var n int
	if err := m2.store.db.QueryRow(`SELECT COUNT(*) FROM usage`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("rows after restart = %d (%v), want 5", n, err)
	}
	if arch2, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "usage.db")); len(arch2) != 1 {
		t.Fatalf("archives after restart: %v", arch2)
	}
}

// 最老的 v1 usage.db（没有 period_usage）：usage 与水位照样迁移，period_usage 为空，之后 SyncPeriods 照常建立。
func TestUsageMigrationFromV1WithoutPeriodTable(t *testing.T) {
	dir := t.TempDir()
	writeLegacyUsageDB(t, dir, true)
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	var n, p int
	_ = m.store.db.QueryRow(`SELECT COUNT(*) FROM usage`).Scan(&n)
	_ = m.store.db.QueryRow(`SELECT COUNT(*) FROM period_usage`).Scan(&p)
	if n != 4 || p != 0 {
		t.Fatalf("usage=%d period_usage=%d, want 4 and 0", n, p)
	}
	if err := m.SyncPeriods(map[string]int64{"user_alice01": 3600}); err != nil {
		t.Fatal(err)
	}
	if used, ok, _ := m.PeriodUsed("user_alice01"); !ok || used != 310 { // 自起点所在小时起的合计：100+200+5+5
		t.Fatalf("period used = %d %v, want 310 from history", used, ok)
	}
}

// 复制中途失败：整体回滚（目标表为空、没有标记），旧 usage.db 原样保留；排除故障后重试成功，归档只有一份。
func TestUsageMigrationFailureRollsBackAndRetries(t *testing.T) {
	dir := t.TempDir()
	old := writeLegacyUsageDB(t, dir, false)
	want := dumpMetering(t, old)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER f_seq BEFORE INSERT ON usage WHEN NEW.seq = 8 BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	if _, err := OpenUsageMeter(filepath.Join(dir, "usage.db")); err == nil {
		t.Fatal("migration must fail when a copy step fails")
	}
	if _, err := os.Stat(filepath.Join(dir, "usage.db")); err != nil {
		t.Fatalf("legacy usage.db must stay in place after a failed migration: %v", err)
	}
	chk, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	var rows int
	_ = chk.db.QueryRow(`SELECT COUNT(*) FROM usage`).Scan(&rows)
	if _, ok, _ := chk.metaGet(metaUsageMigrated); rows != 0 || ok {
		t.Fatalf("failed migration left rows=%d marker=%v", rows, ok)
	}
	if _, err := chk.db.Exec(`DROP TRIGGER f_seq`); err != nil {
		t.Fatal(err)
	}
	_ = chk.Close()

	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := dumpMetering(t, m.store.db); got != want {
		t.Fatalf("after retry\n got: %s\nwant: %s", got, want)
	}
	if arch, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "usage.db")); len(arch) != 1 {
		t.Fatalf("failed attempt + retry left %d archives, want 1", len(arch))
	}
}

// 复制后核对：源与目标的指纹（行数/最大 seq/字节和）不一致就整体回滚。用触发器让一行被“悄悄忽略”来制造不一致。
func TestUsageMigrationVerificationCatchesSilentLoss(t *testing.T) {
	dir := t.TempDir()
	writeLegacyUsageDB(t, dir, false)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER f_drop BEFORE INSERT ON usage WHEN NEW.seq = 5 BEGIN SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	_, err = OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("err=%v, want verification failure", err)
	}
	chk, _ := openNodeDBNoImport(t, dir)
	var rows int
	_ = chk.db.QueryRow(`SELECT COUNT(*) FROM usage`).Scan(&rows)
	_ = chk.Close()
	if rows != 0 {
		t.Fatalf("silent loss was committed: %d rows", rows)
	}
}

// 目标表已有计量行而没有迁移标记：拒绝合并（seq 会冲突），旧文件不动。
func TestUsageMigrationRefusesToMergeIntoNonEmptyTables(t *testing.T) {
	dir := t.TempDir()
	writeLegacyUsageDB(t, dir, false)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`INSERT INTO usage VALUES ('user_zed00001','sub',3600,1,1,1)`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	if _, err := OpenUsageMeter(filepath.Join(dir, "usage.db")); err == nil || !strings.Contains(err.Error(), "refusing to merge") {
		t.Fatalf("err=%v, want refusal", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "usage.db")); err != nil {
		t.Fatalf("legacy file touched: %v", err)
	}
}

// 损坏的 usage.db：拒绝启动，文件原样保留（运维可把它移开以空计量启动）。
func TestUsageMigrationCorruptLegacyRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	garbage := []byte(strings.Repeat("this is not a sqlite database ", 50))
	if err := os.WriteFile(filepath.Join(dir, "usage.db"), garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenUsageMeter(filepath.Join(dir, "usage.db")); err == nil {
		t.Fatal("corrupt usage.db must refuse to start")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "usage.db")); string(b) != string(garbage) {
		t.Fatal("corrupt usage.db was modified")
	}
}

// 已迁移后又出现 usage.db（降级到 2.0.x 运行过再升级）：其中的 seq 与现库冲突，不导入；归档、移走、告警。
func TestUsageMigrationStaleLegacyFileArchivedNotImported(t *testing.T) {
	dir := t.TempDir()
	first, err := OpenUsageMeter(filepath.Join(dir, "usage.db")) // 全新节点：写迁移标记
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	writeLegacyUsageDB(t, dir, false)
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	var n int
	_ = m.store.db.QueryRow(`SELECT COUNT(*) FROM usage`).Scan(&n)
	if n != 0 {
		t.Fatalf("stale usage.db was imported: %d rows", n)
	}
	if arch, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "usage.db")); len(arch) != 1 {
		t.Fatalf("stale usage.db not archived: %v", arch)
	}
	if _, err := os.Stat(filepath.Join(dir, "usage.db")); !os.IsNotExist(err) {
		t.Fatal("stale usage.db still in place")
	}
	if !strings.Contains(logs.String(), "NOT imported") {
		t.Fatalf("no warning: %q", logs.String())
	}
}

// 全新节点：没有旧计量库，不产生归档，计量照常。
func TestUsageMigrationFreshNode(t *testing.T) {
	dir := t.TempDir()
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	m.CellFor("user_new00001", "sub").Add(1, 2)
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	recs, _, err := m.Page("", 10)
	if err != nil || len(recs) != 1 || recs[0].Seq != 1 {
		t.Fatalf("fresh node first record: %+v %v", recs, err)
	}
	if arch, _ := filepath.Glob(filepath.Join(dir, "archive", "*")); len(arch) != 0 {
		t.Fatalf("fresh node created archives: %v", arch)
	}
}

// openNodeDBNoImport 打开节点库但**不触发 usage.db 迁移**（测试里预置触发器/行用）：先把旧 usage.db 暂时改名。
func openNodeDBNoImport(t *testing.T, dir string) (*nodeDB, error) {
	t.Helper()
	legacy := filepath.Join(dir, "usage.db")
	hold := legacy + ".hold"
	renamed := false
	if _, err := os.Stat(legacy); err == nil {
		for _, suf := range []string{"", "-wal", "-shm"} {
			if err := os.Rename(legacy+suf, hold+suf); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		}
		renamed = true
	}
	ndb, err := openNodeDB(dir)
	if renamed {
		for _, suf := range []string{"", "-wal", "-shm"} {
			if rerr := os.Rename(hold+suf, legacy+suf); rerr != nil && !os.IsNotExist(rerr) {
				t.Fatalf("restore legacy: %v", rerr)
			}
		}
	}
	// 这次打开已写了“无旧库”的迁移标记——预置阶段要的是未迁移状态，删掉它
	if err == nil {
		if _, derr := ndb.db.Exec(`DELETE FROM meta WHERE k = ?`, metaUsageMigrated); derr != nil {
			t.Fatal(derr)
		}
	}
	return ndb, err
}

// 升级端到端：2.0.x 的数据目录里有 usage.db，用 usage_api 开启的完整 Server 启动，中台经 C6 接口拿到的记录、seq 与游标语义不变。
func TestServerUpgradeServesLegacyUsageThroughC6(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeLegacyUsageDB(t, dataDir, false)
	cfgPath := filepath.Join(dir, "edge.json")
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(cfgPath, []byte(`{"usage_api":true,"metering_key":"`+key+`","node_id":"node-upgrade01"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg ServerConfig
	raw, _ := os.ReadFile(cfgPath)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	listen, host := findTestAddr()
	cfg.Listen, cfg.Domain, cfg.DataDir, cfg.ConfigPath = listen, host, dataDir, cfgPath
	cfg.UsageAPI, cfg.AllowSelfSignedCertForTest = true, true
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer on a 2.0.x data dir: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	get := func(cursor string) (int, usagePage) {
		req := httptest.NewRequest(http.MethodGet, "/v1/usage?cursor="+cursor, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		var pg usagePage
		_ = json.Unmarshal(rec.Body.Bytes(), &pg)
		return rec.Code, pg
	}
	code, pg := get("0")
	if code != http.StatusOK || pg.NodeID != "node-upgrade01" || len(pg.Records) != 4 || pg.NextCursor != "8" {
		t.Fatalf("first page: code=%d %+v", code, pg)
	}
	got := []int64{}
	for _, r := range pg.Records {
		got = append(got, r.Seq)
	}
	if fmt.Sprint(got) != "[3 5 7 8]" {
		t.Fatalf("seqs = %v, want [3 5 7 8] (unchanged by migration)", got)
	}
	if code, pg := get("8"); code != http.StatusOK || len(pg.Records) != 0 || pg.NextCursor != "8" {
		t.Fatalf("cursor at the old max: code=%d %+v (nothing may be re-delivered)", code, pg)
	}
	if code, _ := get("1"); code != http.StatusGone {
		t.Fatalf("cursor below the pruned watermark: %d, want 410", code)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "usage.db")); !os.IsNotExist(err) {
		t.Fatalf("legacy usage.db left in place: %v", err)
	}
}

// ---- 复审问题的回归用例 ----

// failFirstMigration 制造“归档已写好、复制失败”的状态（返回旧库的转储与归档路径），之后由调用方破坏归档再重试。
func failFirstMigration(t *testing.T, dir string) (want, archive string) {
	t.Helper()
	old := writeLegacyUsageDB(t, dir, false)
	want = dumpMetering(t, old)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER f_seq BEFORE INSERT ON usage WHEN NEW.seq = 8 BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	if _, err := OpenUsageMeter(filepath.Join(dir, "usage.db")); err == nil {
		t.Fatal("migration must fail when a copy step fails")
	}
	arch, _ := filepath.Glob(filepath.Join(dir, "archive", "*", "usage.db"))
	if len(arch) != 1 {
		t.Fatalf("want exactly one archive after failed attempt, got %v", arch)
	}
	chk, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chk.db.Exec(`DROP TRIGGER f_seq`); err != nil {
		t.Fatal(err)
	}
	_ = chk.Close()
	return want, arch[0]
}

func dumpFile(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	return dumpMetering(t, db)
}

// 归档被截断（VACUUM INTO 崩溃的残留）：重试时不得当作有效备份复用，要重做，之后才删旧库。
func TestUsageMigrationRebuildsTruncatedArchive(t *testing.T) {
	dir := t.TempDir()
	want, arch := failFirstMigration(t, dir)
	st, _ := os.Stat(arch)
	if err := os.Truncate(arch, st.Size()/2); err != nil {
		t.Fatal(err)
	}
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := dumpFile(t, arch); got != want {
		t.Fatalf("archive not rebuilt\n got: %s\nwant: %s", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "usage.db")); !os.IsNotExist(err) {
		t.Fatal("legacy usage.db must be removed after a verified archive + commit")
	}
}

// 同指纹目录里内容不同的归档（行数、最大 seq、字节和都相同，只是行间字节互换）：逐行比对发现，重做。
func TestUsageMigrationRebuildsArchiveWithSameFingerprintButDifferentRows(t *testing.T) {
	dir := t.TempDir()
	want, arch := failFirstMigration(t, dir)
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(arch))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE usage SET bytes_up = CASE seq WHEN 3 THEN 5 WHEN 7 THEN 100 ELSE bytes_up END WHERE seq IN (3, 7)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if dumpFile(t, arch) == want {
		t.Fatal("test setup: archive was not altered")
	}
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := dumpFile(t, arch); got != want {
		t.Fatalf("archive not rebuilt\n got: %s\nwant: %s", got, want)
	}
}

// 上次崩溃留下的 .tmp（归档本身也不在）不影响重试，也不被当成归档。
func TestUsageMigrationIgnoresLeftoverArchiveTmp(t *testing.T) {
	dir := t.TempDir()
	want, arch := failFirstMigration(t, dir)
	if err := os.Remove(arch); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(arch+".tmp", []byte("half written"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := dumpFile(t, arch); got != want {
		t.Fatalf("archive wrong after retry\n got: %s\nwant: %s", got, want)
	}
	if _, err := os.Stat(arch + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("leftover .tmp not cleaned")
	}
}

// 指纹发现不了的差异：复制后 usage_meta 的值被改（pruned_below），行数相同。逐行比对必须抓住并整体回滚。
func TestUsageMigrationVerificationCatchesChangedMetaValue(t *testing.T) {
	dir := t.TempDir()
	writeLegacyUsageDB(t, dir, false)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER f_meta AFTER INSERT ON usage_meta BEGIN UPDATE usage_meta SET v = v + 1 WHERE k = NEW.k; END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	_, err = OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("err=%v, want verification failure", err)
	}
	chk, _ := openNodeDBNoImport(t, dir)
	var rows int
	_ = chk.db.QueryRow(`SELECT COUNT(*) FROM usage_meta`).Scan(&rows)
	_ = chk.Close()
	if rows != 0 {
		t.Fatalf("tampered usage_meta was committed: %d rows", rows)
	}
}

// 指纹发现不了的差异：两行之间字节互换（行数、最大 seq、求和都不变）。
func TestUsageMigrationVerificationCatchesSwappedRowBytes(t *testing.T) {
	dir := t.TempDir()
	writeLegacyUsageDB(t, dir, false)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`CREATE TRIGGER f_swap AFTER INSERT ON usage WHEN NEW.seq = 8 BEGIN
		UPDATE usage SET bytes_up = CASE seq WHEN 3 THEN 5 WHEN 7 THEN 100 ELSE bytes_up END WHERE seq IN (3, 7); END`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	_, err = OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("err=%v, want verification failure", err)
	}
}

// 目标库的 usage_meta 已有行（没有标记）也拒绝合并，而不只看 usage/period_usage。
func TestUsageMigrationRefusesWhenTargetMetaNotEmpty(t *testing.T) {
	dir := t.TempDir()
	writeLegacyUsageDB(t, dir, false)
	pre, err := openNodeDBNoImport(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pre.db.Exec(`INSERT INTO usage_meta VALUES ('pruned_below', 99)`); err != nil {
		t.Fatal(err)
	}
	_ = pre.Close()
	if _, err := OpenUsageMeter(filepath.Join(dir, "usage.db")); err == nil || !strings.Contains(err.Error(), "refusing to merge") {
		t.Fatalf("err=%v, want refusal", err)
	}
}

// stat 报“非不存在”的错误（这里用符号链接环得到 ELOOP；root 下权限错误造不出来）：不得当作“没有旧库”写 none 标记，
// 否则下次启动会把真实的 usage.db 当陈旧文件归档删除、不导入——计费数据丢失。
func TestUsageMigrationStatErrorIsNotTreatedAsAbsent(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "usage.db")
	if err := os.Symlink("usage.db", legacy); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := OpenUsageMeter(legacy); err == nil {
		t.Fatal("stat error must refuse to start")
	}
	if err := os.Remove(legacy); err != nil {
		t.Fatal(err)
	}
	// 失败那次若写了 none 标记，下面放进真实旧库再启动就会被当陈旧文件丢掉：模拟“临时错误恢复后”的下一次启动
	old := writeLegacyUsageDB(t, dir, false)
	want := dumpMetering(t, old)
	m, err := OpenUsageMeter(legacy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if got := dumpMetering(t, m.store.db); got != want {
		t.Fatalf("real usage.db lost after a transient stat error\n got: %s\nwant: %s", got, want)
	}
}

// 已迁移后出现的陈旧 usage.db 损坏：不阻止启动，原样移进 archive/，WARN。
func TestUsageMigrationStaleCorruptFileDoesNotBlockStart(t *testing.T) {
	dir := t.TempDir()
	first, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	garbage := []byte(strings.Repeat("not a sqlite database ", 80))
	if err := os.WriteFile(filepath.Join(dir, "usage.db"), garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("stale corrupt file must not block start: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := os.Stat(filepath.Join(dir, "usage.db")); !os.IsNotExist(err) {
		t.Fatal("stale corrupt usage.db still in place")
	}
	moved, _ := filepath.Glob(filepath.Join(dir, "archive", "*stale*", "usage.db"))
	if len(moved) != 1 {
		t.Fatalf("stale file not moved aside: %v", moved)
	}
	if b, _ := os.ReadFile(moved[0]); string(b) != string(garbage) {
		t.Fatal("moved-aside file content changed")
	}
	if !strings.Contains(logs.String(), "NOT imported") {
		t.Fatalf("no warning: %q", logs.String())
	}
}

// 已迁移后出现 0 字节 usage.db：同样移开继续。
func TestUsageMigrationStaleZeroByteFileDoesNotBlockStart(t *testing.T) {
	dir := t.TempDir()
	first, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	if err := os.WriteFile(filepath.Join(dir, "usage.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
	if err != nil {
		t.Fatalf("zero-byte stale file must not block start: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := os.Stat(filepath.Join(dir, "usage.db")); !os.IsNotExist(err) {
		t.Fatal("zero-byte usage.db still in place")
	}
}

// 未迁移时遇到 0 字节 / 没有任何表的 usage.db：视为空库，移开、写标记、照常启动，计量 seq 从 1 开始。
func TestUsageMigrationEmptyLegacyFileStartsEmpty(t *testing.T) {
	for name, mk := range map[string]func(t *testing.T, path string){
		"zero-byte": func(t *testing.T, path string) {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"no-tables": func(t *testing.T, path string) { // 有头部、没有表：只设了 user_version
			db, err := sql.Open("sqlite", "file:"+url.PathEscape(path))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`PRAGMA user_version = 2`); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			legacy := filepath.Join(dir, "usage.db")
			mk(t, legacy)
			m, err := OpenUsageMeter(legacy)
			if err != nil {
				t.Fatalf("empty legacy file must not block start: %v", err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if _, err := os.Stat(legacy); !os.IsNotExist(err) {
				t.Fatal("empty usage.db still in place")
			}
			var marker int
			if err := m.store.db.QueryRow(`SELECT COUNT(*) FROM meta WHERE k = ?`, metaUsageMigrated).Scan(&marker); err != nil || marker != 1 {
				t.Fatalf("migration marker count=%d err=%v", marker, err)
			}
			m.CellFor("user_new00001", "sub").Add(1, 2)
			if err := m.Flush(); err != nil {
				t.Fatal(err)
			}
			recs, _, err := m.Page("", 10)
			if err != nil || len(recs) != 1 || recs[0].Seq != 1 {
				t.Fatalf("first record after empty import: %+v %v", recs, err)
			}
		})
	}
}

// Close 之后：计量器已停、节点库句柄已置空，迟到的 setUsageAPI 只会得到错误，不会新建没人停的落盘协程；
// 关闭前已累加的字节在最后一次落盘里持久化（重开能读到）。
func TestServerCloseFlushesMeteringAndRejectsLateUsageAPI(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "edge.json")
	const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(cfgPath, []byte(`{"usage_api":true,"metering_key":"`+key+`","node_id":"node-close0001"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg ServerConfig
	raw, _ := os.ReadFile(cfgPath)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	listen, host := findTestAddr()
	cfg.Listen, cfg.Domain, cfg.DataDir, cfg.ConfigPath = listen, host, dataDir, cfgPath
	cfg.UsageAPI, cfg.AllowSelfSignedCertForTest = true, true
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	srv.cfgMu.Lock()
	meter := srv.usageMeter
	srv.cfgMu.Unlock()
	if meter == nil {
		t.Fatal("usage meter not running")
	}
	meter.CellFor("user_close0001", "sub").Add(7, 9) // 只在内存里，必须靠 Close 的最后一次落盘持久化
	srv.Close()

	if _, err := srv.setUsageAPI(true); err == nil {
		t.Fatal("setUsageAPI after Close must fail (node db closed), not create a meter")
	}
	srv.cfgMu.Lock()
	late := srv.usageMeter
	srv.cfgMu.Unlock()
	if late != nil {
		t.Fatal("a metering goroutine was created after Close")
	}
	ndb, err := openNodeDB(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer ndb.Close()
	var up, down int64
	if err := ndb.db.QueryRow(`SELECT COALESCE(SUM(bytes_up),0), COALESCE(SUM(bytes_down),0) FROM usage WHERE uid = 'user_close0001'`).Scan(&up, &down); err != nil {
		t.Fatal(err)
	}
	if up != 7 || down != 9 {
		t.Fatalf("final flush lost: up=%d down=%d, want 7/9", up, down)
	}
}

// 主文件被截成 0 字节而 -wal 里有数据：SQLite 一 ATTACH 就会删掉 WAL。未迁移时必须拒绝启动、两个文件原样保留；
// 已迁移后的陈旧文件则不 ATTACH，整组原样移进 archive/，WAL 内容保全。
func TestUsageMigrationOrphanWALIsNeverDiscarded(t *testing.T) {
	walBytes := []byte(strings.Repeat("wal frame data ", 100))
	setup := func(t *testing.T) (dir, legacy string) {
		dir = t.TempDir()
		legacy = filepath.Join(dir, "usage.db")
		if err := os.WriteFile(legacy, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacy+"-wal", walBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Run("unmigrated-refuses", func(t *testing.T) {
		dir, legacy := setup(t)
		if _, err := OpenUsageMeter(legacy); err == nil {
			t.Fatal("must refuse to start")
		}
		if b, err := os.ReadFile(legacy + "-wal"); err != nil || string(b) != string(walBytes) {
			t.Fatalf("-wal was discarded or changed: %v", err)
		}
		_ = dir
	})
	t.Run("stale-moved-aside-with-wal", func(t *testing.T) {
		dir := t.TempDir()
		first, err := OpenUsageMeter(filepath.Join(dir, "usage.db"))
		if err != nil {
			t.Fatal(err)
		}
		_ = first.Close()
		legacy := filepath.Join(dir, "usage.db")
		_ = os.WriteFile(legacy, nil, 0o600)
		_ = os.WriteFile(legacy+"-wal", walBytes, 0o600)
		m, err := OpenUsageMeter(legacy)
		if err != nil {
			t.Fatalf("stale file must not block start: %v", err)
		}
		t.Cleanup(func() { _ = m.Close() })
		moved, _ := filepath.Glob(filepath.Join(dir, "archive", "*stale*", "usage.db-wal"))
		if len(moved) != 1 {
			t.Fatalf("-wal not preserved in archive: %v", moved)
		}
		if b, _ := os.ReadFile(moved[0]); string(b) != string(walBytes) {
			t.Fatal("preserved -wal content changed")
		}
	})
}
