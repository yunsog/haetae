// SPDX-License-Identifier: Apache-2.0

package main

// valid_test.go : 직전 정상 publication point 저장 / 번호 / 정리 (끝에서 끝까지는 실제 스냅샷으로 확인 : 저장소 파일 0 개여도 VRP 차이 0)

import (
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// validCert : 저장 폴더 키 (공개 키 + notify + manifest URI) 만 채운 CA
func validCert(key, notify, mft string) *rpkiCert {
	return &rpkiCert{X509: &x509.Certificate{RawSubjectPublicKeyInfo: []byte(key)}, Notify: notify, Manifest: mft}
}

func TestStoreValid(t *testing.T) {
	cache, vd := t.TempDir(), t.TempDir()
	src := filepath.Join(cache, "a.roa")
	os.WriteFile(src, []byte("roa v1"), 0644)
	pp := &pubPoint{mft: &rpkiManifest{Number: big.NewInt(5)}, mftDER: []byte("mft 5"),
		files: []mftEntry{{Name: "a.roa", Data: []byte("roa v1")}, {Name: "b.crl", Data: []byte("crl")}},
		paths: map[string]string{"a.roa": src}}
	dir := validPPDir(vd, validCert("key", "https://h/n.xml", "rsync://h/repo/ca.mft"))
	if storedNumber(dir) != nil {
		t.Error("number before store")
	}
	if err := storeValid(dir, "ca.mft", pp); err != nil {
		t.Fatal(err)
	}
	if n := storedNumber(dir); n == nil || n.Int64() != 5 {
		t.Errorf("number %v", n)
	}
	at := validAt(dir)
	for name, want := range map[string]string{"ca.mft": "mft 5", "a.roa": "roa v1", "b.crl": "crl"} {
		p, _ := at("rsync://h/repo/" + name)
		if b, _ := os.ReadFile(p); string(b) != want {
			t.Errorf("%s = %q", name, b)
		}
	}
	// 캐시 쪽 파일이 새것으로 바뀌어도 (rename = 새 inode) 저장본은 그대로
	os.WriteFile(src+".new", []byte("roa v2"), 0644)
	os.Rename(src+".new", src)
	if b, _ := os.ReadFile(filepath.Join(dir, "a.roa")); string(b) != "roa v1" {
		t.Errorf("stored changed: %q", b)
	}
	// 같은 manifest 라도 파일이 비었으면 (fsync 전 판의 정전) 다시 저장 (B4)
	os.WriteFile(filepath.Join(dir, "b.crl"), nil, 0644)
	if err := storeValid(dir, "ca.mft", pp); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "b.crl")); string(b) != "crl" {
		t.Errorf("empty file not rewritten: %q", b)
	}
	// 새 manifest -> 바꿔 끼움 (옛 파일 없어짐)
	pp2 := &pubPoint{mft: &rpkiManifest{Number: big.NewInt(6)}, mftDER: []byte("mft 6"),
		files: []mftEntry{{Name: "c.roa", Data: []byte("c")}}, paths: map[string]string{}}
	if err := storeValid(dir, "ca.mft", pp2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.roa")); err == nil {
		t.Error("old file left")
	}
	if n := storedNumber(dir); n.Int64() != 6 {
		t.Errorf("number %v", n)
	}
	if _, err := at("rsync://h/repo/.."); err == nil { // 파일 이름만 쓰므로 ".." 만 남는 경우
		t.Error("bad name accepted")
	}
	// 정리 : 본 것은 남기고 안 본 것만 (0.3.0 전 모양의 호스트 폴더, 끊긴 .tmp 도)
	other := validPPDir(vd, validCert("key", "https://h/n.xml", "rsync://h/repo/other.mft"))
	os.MkdirAll(other, 0755)
	os.MkdirAll(dir+".tmp", 0755)
	os.MkdirAll(filepath.Join(vd, "h", "repo", "ca.mft.d"), 0755)
	if n := cleanValid(vd, map[string]bool{dir: true}); n != 2 {
		t.Errorf("removed %d", n)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Error("seen dir removed")
	}
	for _, p := range []string{other, dir + ".tmp", filepath.Join(vd, "h")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s left", p)
		}
	}
}

// 저장 폴더는 같은 manifest URI 라도 공개 키나 notify 가 다르면 다름 (11-05 검토 3 : 남의 저장본 덮어쓰기)
func TestValidPPDirKey(t *testing.T) {
	vd := t.TempDir()
	victim := validPPDir(vd, validCert("victim key", "https://rir/n.xml", "rsync://rir/repo/ca.mft"))
	for name, c := range map[string]*rpkiCert{
		"other key":    validCert("attacker key", "https://rir/n.xml", "rsync://rir/repo/ca.mft"),
		"other notify": validCert("victim key", "https://evil/n.xml", "rsync://rir/repo/ca.mft"),
	} {
		if validPPDir(vd, c) == victim {
			t.Errorf("%s: same dir", name)
		}
	}
	if filepath.Dir(victim) != vd {
		t.Errorf("not flat: %s", victim)
	}
}

// 번호 역행 : 저장본이 유효하면 저장본, 이미 유효하지 않으면 새것을 받음 (11-05 검토 4)
func TestWithValidNumberBack(t *testing.T) {
	vd := t.TempDir()
	v := newValidator("", time.Now(), 1)
	dir := validPPDir(vd, validCert("k", "", "rsync://h/repo/ca.mft"))
	mk := func(n int64) *pubPoint {
		return &pubPoint{mft: &rpkiManifest{Number: big.NewInt(n)}, mftDER: []byte(big.NewInt(n).String()), paths: map[string]string{}}
	}
	okOld := func() (*pubPoint, error) { return mk(9), nil }
	badOld := func() (*pubPoint, error) { return nil, errors.New("expired") }

	// 처음 : 저장
	if pp, fb, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(9), nil, badOld); err != nil || fb || pp.mft.Number.Int64() != 9 {
		t.Fatalf("first: %v %v", fb, err)
	}
	// 번호 작아짐 + 저장본 유효 -> 저장본
	if pp, fb, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(3), nil, okOld); err != nil || !fb || pp.mft.Number.Int64() != 9 {
		t.Fatalf("back, old valid: %v %v", fb, err)
	}
	// 새것이 틀림 + 저장본도 틀림 -> 거부
	if _, _, err := v.withValid(dir, "rsync://h/repo/ca.mft", nil, errors.New("bad hash"), badOld); err == nil || !strings.Contains(err.Error(), "previous valid copy") {
		t.Fatalf("both bad: %v", err)
	}
	// 번호 작아짐 + 저장본 만료 -> 새것을 받고 저장 (전에는 영구 거부)
	if pp, fb, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(3), nil, badOld); err != nil || fb || pp.mft.Number.Int64() != 3 {
		t.Fatalf("back, old expired: %v %v", fb, err)
	}
	if n := storedNumber(dir); n == nil || n.Int64() != 3 {
		t.Errorf("stored %v", n)
	}
}

// thisUpdate 역행 (RFC 9286 4.2.1, RFC 9981 2 장의 전제) : 번호가 커도 thisUpdate 가 앞서면 저장본
func TestWithValidThisUpdateBack(t *testing.T) {
	vd := t.TempDir()
	v := newValidator("", time.Now(), 1)
	dir := validPPDir(vd, validCert("k", "", "rsync://h/repo/ca.mft"))
	base := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
	mk := func(n int64, tu time.Time) *pubPoint {
		return &pubPoint{mft: &rpkiManifest{Number: big.NewInt(n), ThisUpdate: tu}, mftDER: []byte(big.NewInt(n).String()), paths: map[string]string{}}
	}
	okOld := func() (*pubPoint, error) { return mk(9, base), nil }

	if _, _, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(9, base), nil, okOld); err != nil {
		t.Fatal(err)
	}
	if got := storedThisUpdate(dir); !got.Equal(base) {
		t.Fatalf("stored thisUpdate %v", got)
	}
	// 번호는 크지만 thisUpdate 가 앞섬 -> 저장본
	if pp, fb, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(10, base.Add(-time.Hour)), nil, okOld); err != nil || !fb || pp.mft.Number.Int64() != 9 {
		t.Fatalf("thisUpdate back: %v %v", fb, err)
	}
	// 번호도 크고 thisUpdate 도 뒤 -> 새것
	if pp, fb, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(10, base.Add(time.Hour)), nil, okOld); err != nil || fb || pp.mft.Number.Int64() != 10 {
		t.Fatalf("forward: %v %v", fb, err)
	}
	// THISUPDATE 가 없는 옛 저장본 (0.4.0 전) = 번호만 비교
	os.Remove(filepath.Join(dir, "THISUPDATE"))
	if _, fb, err := v.withValid(dir, "rsync://h/repo/ca.mft", mk(11, base), nil, okOld); err != nil || fb {
		t.Fatalf("old store: %v %v", fb, err)
	}
}

// manifest 파일 이름이 바뀌면 경고 (RFC 9981 2), 폴더만 바뀌면 경고 없음, 직전 표가 없으면 비교 안 함
func TestNoteMftName(t *testing.T) {
	const what = "warn: manifest filename changed, manifest number reset (RFC 9981)"
	v1 := newValidator("", time.Now(), 1)
	v1.noteMftName(validCert("a", "", "rsync://h/repo/a.mft"))
	v1.noteMftName(validCert("b", "", "rsync://h/repo/b.mft"))
	if v1.count[what] != 0 {
		t.Fatal("warned without previous run")
	}
	v2 := newValidator("", time.Now(), 1)
	v2.PrevMftNames = v1.mftNames
	v2.noteMftName(validCert("a", "", "rsync://h/repo/a2.mft")) // 이름 바뀜
	v2.noteMftName(validCert("b", "", "rsync://h/new/b.mft"))   // 폴더만 바뀜
	v2.noteMftName(validCert("c", "", "rsync://h/repo/c.mft"))  // 새 CA
	if v2.count[what] != 1 {
		t.Errorf("warnings %d, want 1", v2.count[what])
	}
	if ex := v2.warnEx[strings.TrimPrefix(what, "warn: ")]; len(ex) != 1 || ex[0] != "rsync://h/repo/a.mft -> rsync://h/repo/a2.mft" {
		t.Errorf("example %v", ex)
	}

	// 같은 공개 키, 다른 발급자 (AKI) = 다른 CA : 남의 키를 넣은 가짜가 다른 이름을 가리켜도 경고 없음
	fake := validCert("a", "", "rsync://h/fake/other.mft")
	fake.AKI = []byte("attacker")
	v3 := newValidator("", time.Now(), 1)
	v3.PrevMftNames = v2.mftNames
	v3.noteMftName(fake)
	v3.noteMftName(validCert("a", "", "rsync://h/repo/a2.mft"))
	if v3.count[what] != 0 {
		t.Errorf("fake with another issuer warned %d times", v3.count[what])
	}
	v4 := newValidator("", time.Now(), 1)
	v4.PrevMftNames = v3.mftNames
	v4.noteMftName(validCert("a", "", "rsync://h/repo/a2.mft"))
	v4.noteMftName(fake)
	if v4.count[what] != 0 {
		t.Errorf("next cycle warned %d times", v4.count[what])
	}
}

// 거부 객체도 파싱이 됐으면 유효 기간 / sha256 / summary 를 남김 (11-21 장승 요청)
func TestRejectKeepsParsed(t *testing.T) {
	v := newValidator("", time.Now(), 1)
	ctx := &caCtx{URI: "rsync://h/ca.cer", TA: "test"}
	bad := errors.New("certificate is not yet valid")

	b, err := os.ReadFile("testdata/seed/a.roa")
	if err != nil {
		t.Fatal(err)
	}
	roa, err := parseROA(b)
	if err != nil {
		t.Fatal(err)
	}
	v.rejectSigned(ctx, mftEntry{URI: "rsync://h/a.roa", Data: b}, "roa", bad, roa.signedObject, roa, nil)
	// 파싱 실패 = 지금처럼 기간 / summary 없음 (sha256 은 파일이 있어 남음)
	v.rejectSigned(ctx, mftEntry{URI: "rsync://h/x.roa", Data: []byte{1}}, "roa", bad, nil, nil, nil)

	cb, err := os.ReadFile("testdata/seed/ca.cer")
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseCert(cb, false)
	if err != nil {
		t.Fatal(err)
	}
	v.rejectCert("rsync://h/ca2.cer", "test", ctx.URI, bad, c, cb, "", nil)

	o := v.objects[0]
	m, _ := o.Summary.(map[string]any)
	if o.Status != "rejected" || o.NotBefore.IsZero() || !o.NotAfter.Equal(roa.EE.X509.NotAfter) || o.SHA256 == "" ||
		m == nil || m["asn"] != roa.ASN || len(objASNs(&o)) != 1 {
		t.Errorf("roa: %+v", o)
	}
	if o := v.objects[1]; !o.NotAfter.IsZero() || o.Summary != nil || o.SHA256 == "" {
		t.Errorf("unparsed roa: %+v", o)
	}
	o = v.objects[2]
	m, _ = o.Summary.(map[string]any)
	if o.NotAfter.IsZero() || m == nil || m["kind"] != "CA" || m["ski"] == nil || m["repository"] == nil {
		t.Errorf("cer: %+v", o)
	}
}
