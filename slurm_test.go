// SPDX-License-Identifier: Apache-2.0

package main

// slurm_test.go : SLURM 빼기 / 더하기

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSLURM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "slurm.json")
	os.WriteFile(p, []byte(`{
 "slurmVersion": 2,
 "validationOutputFilters": {
  "prefixFilters": [ {"prefix": "10.0.0.0/8", "comment": "10/8 아래 전부"}, {"asn": 64496} ],
  "bgpsecFilters": [],
  "aspaFilters": [ {"customerAsn": 64499} ]
 },
 "locallyAddedAssertions": {
  "prefixAssertions": [ {"asn": 64500, "prefix": "198.51.100.0/24", "maxPrefixLength": 24} ],
  "bgpsecAssertions": [],
  "aspaAssertions": [ {"customerAsn": 64500, "providerAsns": [64501]} ]
 }
}`), 0644)
	s, err := loadSLURM(p)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		asn  uint32
		pfx  string
		drop bool
	}{
		{1, "10.1.0.0/16", true}, // 10/8 안
		{1, "10.0.0.0/8", true},  // 같음
		{1, "8.0.0.0/6", false},  // 10/8 보다 넓음 -> 해당 안 됨
		{64496, "192.0.2.0/24", true},
		{2, "192.0.2.0/24", false},
	}
	for _, c := range cases {
		if got := s.filterVRP(c.asn, netip.MustParsePrefix(c.pfx)); got != c.drop {
			t.Errorf("filter AS%d %s = %v", c.asn, c.pfx, got)
		}
	}
	ps := &payloadSet{VRPs: map[rtrVRP]bool{}, Keys: map[rtrKey]bool{}, ASPAs: map[uint32][]uint32{},
		FullExp: map[vrpKey]time.Time{}, Built: time.Now()}
	s.addAssertions(ps)
	if !ps.VRPs[rtrVRP{netip.MustParsePrefix("198.51.100.0/24"), 24, 64500}] {
		t.Error("assertion not added")
	}
	if got := ps.ASPAs[64500]; len(got) != 1 || got[0] != 64501 {
		t.Errorf("aspa assertion %v", got)
	}
	if !s.filterASPA(64499) || s.filterASPA(64500) {
		t.Error("aspa filter")
	}
}

// aspa-slurm-04 : 판과 aspa* 키, providerAsns 규칙
func TestSLURMASPAVersion(t *testing.T) {
	const empty = `"prefixFilters": [], "bgpsecFilters": []`
	const emptyA = `"prefixAssertions": [], "bgpsecAssertions": []`
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"v1 plain", `{"slurmVersion": 1, "validationOutputFilters": {` + empty + `}, "locallyAddedAssertions": {` + emptyA + `}}`, true},
		{"v1 with aspa", `{"slurmVersion": 1, "validationOutputFilters": {` + empty + `, "aspaFilters": []}, "locallyAddedAssertions": {` + emptyA + `}}`, false},
		{"v2 empty aspa", `{"slurmVersion": 2, "validationOutputFilters": {` + empty + `, "aspaFilters": []}, "locallyAddedAssertions": {` + emptyA + `, "aspaAssertions": []}}`, true},
		{"v2 missing aspa", `{"slurmVersion": 2, "validationOutputFilters": {` + empty + `}, "locallyAddedAssertions": {` + emptyA + `}}`, false},
		{"v2 customer in providers", `{"slurmVersion": 2, "validationOutputFilters": {` + empty + `, "aspaFilters": []}, "locallyAddedAssertions": {` + emptyA + `, "aspaAssertions": [{"customerAsn": 1, "providerAsns": [1, 2]}]}}`, false},
		{"v2 not ascending", `{"slurmVersion": 2, "validationOutputFilters": {` + empty + `, "aspaFilters": []}, "locallyAddedAssertions": {` + emptyA + `, "aspaAssertions": [{"customerAsn": 1, "providerAsns": [3, 2]}]}}`, false},
		{"v2 old key names", `{"slurmVersion": 2, "validationOutputFilters": {` + empty + `, "aspaFilters": [{"customer_asid": 1}]}, "locallyAddedAssertions": {` + emptyA + `, "aspaAssertions": []}}`, false},
		{"v3", `{"slurmVersion": 3, "validationOutputFilters": {` + empty + `}, "locallyAddedAssertions": {` + emptyA + `}}`, false},
	}
	for _, c := range cases {
		p := filepath.Join(t.TempDir(), "s.json")
		os.WriteFile(p, []byte(c.body), 0644)
		if _, err := loadSLURM(p); (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
	}
}

// slurmBody : 시험용 SLURM 본문. 빼기 쪽 / 더하기 쪽 조각만 갈아 끼움
func slurmBody(filters, asserts string) string {
	return `{"slurmVersion": 1, "validationOutputFilters": {"prefixFilters": [` + filters + `], "bgpsecFilters": []},` +
		` "locallyAddedAssertions": {"prefixAssertions": [` + asserts + `], "bgpsecAssertions": []}}`
}

func writeSLURM(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "slurm.json")
	if err := os.WriteFile(p, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSLURMTypos : 오타 (모르는 칸) 와 빠진 필수 칸은 오류, 정상 / AS0 을 일부러 적은 것은 통과 (12-05)
func TestSLURMTypos(t *testing.T) {
	good := `{"prefix": "192.0.2.0/24", "asn": 64496}`
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"empty file", slurmBody("", ""), true},
		{"good filter", slurmBody(good, ""), true},
		{"filter asn typo", slurmBody(`{"prefix": "192.0.2.0/24", "asm": 64496}`, ""), false},
		{"assertion asn typo", slurmBody("", `{"asnn": 64496, "prefix": "192.0.2.0/24"}`), false},
		{"maxPrefixLength typo", slurmBody("", `{"asn": 64496, "prefix": "192.0.2.0/24", "maxPrefixLenght": 24}`), false},
		{"assertion without asn", slurmBody("", `{"prefix": "192.0.2.0/24"}`), false},
		{"assertion AS0 written", slurmBody("", `{"asn": 0, "prefix": "192.0.2.0/24"}`), true},
		{"top-level key typo", `{"slurmVersion": 1, "validationOutputFilter": {}, "locallyAddedAssertions": {"prefixAssertions": [], "bgpsecAssertions": []}}`, false},
		{"trailing data", slurmBody(good, "") + `{}`, false},
		{"not JSON", `{`, false},
	}
	for _, c := range cases {
		_, err := loadSLURM(writeSLURM(t, c.body))
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
	}
}

// TestSLURMBGPsecAssertion : routerPublicKey = P-256 SPKI, SKI = 그 키의 SHA-1
func TestSLURMBGPsecAssertion(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	var raw struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	asn1.Unmarshal(spki, &raw)
	h := sha1.Sum(raw.PublicKey.Bytes)
	enc := base64.RawURLEncoding.EncodeToString
	body := func(asnPart, ski, key string) string {
		return `{"slurmVersion": 1, "validationOutputFilters": {"prefixFilters": [], "bgpsecFilters": []},` +
			` "locallyAddedAssertions": {"prefixAssertions": [], "bgpsecAssertions": [{` + asnPart + `"SKI": "` + ski + `", "routerPublicKey": "` + key + `"}]}}`
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaSPKI, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	badSKI := h
	badSKI[0] ^= 0xff
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"good", body(`"asn": 64496, `, enc(h[:]), enc(spki)), true},
		{"no asn", body(``, enc(h[:]), enc(spki)), false},
		{"SKI is not the key hash", body(`"asn": 64496, `, enc(badSKI[:]), enc(spki)), false},
		{"key is not a SPKI", body(`"asn": 64496, `, enc(h[:]), enc([]byte("not a key"))), false},
		{"empty key", body(`"asn": 64496, `, enc(h[:]), ""), false},
		{"RSA key", body(`"asn": 64496, `, enc(h[:]), enc(rsaSPKI)), false},
	}
	for _, c := range cases {
		_, err := loadSLURM(writeSLURM(t, c.body))
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.name, err)
		}
	}
}

// TestChooseSLURM : 파일이 깨졌을 때 마지막 정상본을 계속 쓰는지, 정상본이 없으면 회차를 반영하지 않는지 (12-05)
func TestChooseSLURM(t *testing.T) {
	goodPath := writeSLURM(t, slurmBody(`{"prefix": "10.0.0.0/8"}`, ""))
	badPath := writeSLURM(t, slurmBody(`{"prefix": "10.0.0.0/8", "asm": 1}`, ""))
	missing := filepath.Join(t.TempDir(), "none.json")

	cur, msg, run := chooseSLURM(goodPath, nil)
	if cur == nil || msg != "" || !run {
		t.Fatalf("good file: %v %q %v", cur, msg, run)
	}
	last := cur
	// 깨진 파일 + 마지막 정상본 : 정상본으로 계속
	cur, msg, run = chooseSLURM(badPath, last)
	if cur != last || msg == "" || !run {
		t.Errorf("bad file with last good: same=%v msg=%q run=%v", cur == last, msg, run)
	}
	// 파일이 없어도 같음
	if cur, msg, run = chooseSLURM(missing, last); cur != last || msg == "" || !run {
		t.Errorf("missing file with last good: same=%v msg=%q run=%v", cur == last, msg, run)
	}
	// 깨진 파일 + 정상본 없음 : 반영 안 함
	if cur, msg, run = chooseSLURM(badPath, nil); cur != nil || msg == "" || run {
		t.Errorf("bad file without last good: %v %q %v", cur, msg, run)
	}
	// 고친 파일은 다음 회차에 바로 새 내용
	fixed := writeSLURM(t, slurmBody(`{"prefix": "172.16.0.0/12"}`, ""))
	if cur, msg, run = chooseSLURM(fixed, last); cur == last || msg != "" || !run {
		t.Errorf("fixed file: same=%v msg=%q run=%v", cur == last, msg, run)
	}
}

// TestRunSLURMCheck : -slurm-check 종료 코드
func TestRunSLURMCheck(t *testing.T) {
	if rc := runSLURMCheck(writeSLURM(t, slurmBody(`{"prefix": "10.0.0.0/8"}`, ""))); rc != 0 {
		t.Errorf("good file rc %d", rc)
	}
	if rc := runSLURMCheck(writeSLURM(t, slurmBody(`{"prefix": "10.0.0.0/8", "asm": 1}`, ""))); rc != 1 {
		t.Errorf("typo file rc %d", rc)
	}
	if rc := runSLURMCheck(filepath.Join(t.TempDir(), "none.json")); rc != 1 {
		t.Errorf("missing file rc %d", rc)
	}
}

// TestRunNowSignal : SIGUSR1 이 쉬는 중인 회차 대기를 끝내는 신호 (runNow) 로 이어지고, 여러 번 와도 하나만 쌓임
func TestRunNowSignal(t *testing.T) {
	d := &daemon{runNow: make(chan struct{}, 1)}
	ch := make(chan os.Signal, 4)
	go d.watchRunNow(ch)
	for i := 0; i < 3; i++ {
		ch <- syscall.SIGUSR1
	}
	time.Sleep(100 * time.Millisecond) // 세 신호를 다 처리할 때까지
	select {
	case <-d.runNow:
	case <-time.After(2 * time.Second):
		t.Fatal("no run-now")
	}
	select {
	case <-d.runNow:
		t.Error("more than one queued")
	default:
	}
	close(ch)
}

// TestRunNowSignalReal : 등록한 뒤에는 SIGUSR1 이 프로세스를 끝내지 않고 신호로 옴
func TestRunNowSignalReal(t *testing.T) {
	d := &daemon{runNow: make(chan struct{}, 1)}
	ch := runNowSignal()
	go d.watchRunNow(ch)
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.runNow:
	case <-time.After(2 * time.Second):
		t.Fatal("no run-now from a real SIGUSR1")
	}
	signal.Stop(ch)
}
