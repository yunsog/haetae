// SPDX-License-Identifier: Apache-2.0

package main

// attack_test.go : 알려진 RP 공격 (docs/attack_check.md) 중 코드로 확인한 것의 회귀 시험
//   - 너무 큰 파일 하나가 RRDP snapshot / delta 전체를 버리게 하지 않음 (CURE 논문 "cache disparity")
//   - 논문에서 다른 RP 를 죽인 입력 모양 (잘린 길이, 높은 태그 번호, 잘못된 OID, NUL 한 바이트 ...) 에서 panic 없이 오류

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeSnapshot : snapshot 파일 하나 (session s, serial 1)
func writeSnapshot(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "snapshot.xml")
	x := fmt.Sprintf(`<snapshot xmlns="%s" version="1" session_id="s" serial="1">%s</snapshot>`, rrdpNS, body)
	if err := os.WriteFile(p, []byte(x), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSnapshotOversizeSkipsOnlyThatFile(t *testing.T) {
	small := base64.StdEncoding.EncodeToString([]byte("small"))
	big := base64.StdEncoding.EncodeToString(make([]byte, maxObjectSize+1))
	p := writeSnapshot(t, fmt.Sprintf(`<publish uri="rsync://h/m/a.roa">%s</publish>`+
		`<publish uri="rsync://h/m/big.roa">%s</publish>`+
		`<publish uri="rsync://h/m/b.roa">%s</publish>`, small, big, small))
	dir := t.TempDir()
	if _, err := applySnapshotFile(p, "s", 1, dir); err != nil {
		t.Fatalf("큰 파일 하나로 snapshot 전체가 실패함: %v", err)
	}
	for _, n := range []string{"a.roa", "b.roa"} {
		if _, err := os.Stat(filepath.Join(dir, "h/m", n)); err != nil {
			t.Errorf("%s 가 없음: %v", n, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "h/m/big.roa")); err == nil {
		t.Error("상한을 넘는 파일을 저장함")
	}
}

func TestDeltaOversizeSkipsOnlyThatFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "h/m/a.roa")
	os.MkdirAll(filepath.Dir(a), 0755)
	os.WriteFile(a, []byte("old"), 0644)
	small := base64.StdEncoding.EncodeToString([]byte("small"))
	big := base64.StdEncoding.EncodeToString(make([]byte, maxObjectSize+1))
	// a 를 큰 파일로 교체 (기존 파일은 지워짐), 새 큰 파일은 안 받음, 작은 새 파일은 받음
	p := writeDelta(t, fmt.Sprintf(`<publish uri="rsync://h/m/a.roa" hash="%s">%s</publish>`+
		`<publish uri="rsync://h/m/big.roa">%s</publish>`+
		`<publish uri="rsync://h/m/c.roa">%s</publish>`, hashHex([]byte("old")), big, big, small))
	if _, dirty, err := applyDeltaFile(p, "s", 2, dir); err != nil || dirty {
		t.Fatalf("delta 적용 실패 dirty=%v: %v", dirty, err)
	}
	if _, err := os.Stat(a); err == nil {
		t.Error("큰 파일로 교체된 옛 파일이 남음")
	}
	if _, err := os.Stat(filepath.Join(dir, "h/m/big.roa")); err == nil {
		t.Error("상한을 넘는 새 파일을 저장함")
	}
	if _, err := os.Stat(filepath.Join(dir, "h/m/c.roa")); err != nil {
		t.Errorf("c.roa 가 없음: %v", err)
	}
}

// 논문에서 다른 RP 를 죽인 입력 모양
func craftedInputs() map[string][]byte {
	return map[string][]byte{
		"empty":             {},
		"nul":               {0x00},
		"nul-roa":           {0x30, 0x01, 0x00},
		"high-tag":          {0x30, 0x05, 0x1f, 0x80, 0x01, 0x00, 0x00},
		"more-data-follows": {0x30, 0x04, 0x1f, 0x02, 0x00, 0x00},
		"oid-bit8":          {0x30, 0x04, 0x06, 0x02, 0x2a, 0x80},
		"len-over":          {0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00},
		"len-under":         {0x30, 0x02, 0x04, 0x10, 0x00},
		"indefinite":        {0x30, 0x80, 0x00, 0x00},
		"neg-int":           {0x30, 0x03, 0x02, 0x01, 0xff},
		"ku-long":           {0x30, 0x0c, 0x03, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a},
		"deep":              []byte(strings.Repeat("\x30\x80", 5000)),
		"econtent-empty":    {0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02},
		"utf8-bad":          {0x30, 0x06, 0x0c, 0x04, 0xff, 0xfe, 0xc0, 0x80},
	}
}

func TestCraftedObjectsNoPanic(t *testing.T) {
	parsers := map[string]func([]byte){
		"cert":     func(b []byte) { parseCert(b, false) },
		"cert-ee":  func(b []byte) { parseCert(b, true) },
		"crl":      func(b []byte) { parseCRL(b) },
		"roa":      func(b []byte) { parseROA(b) },
		"manifest": func(b []byte) { parseManifest(b) },
		"aspa":     func(b []byte) { parseASPA(b) },
		"gbr":      func(b []byte) { parseGBR(b) },
	}
	for in, b := range craftedInputs() {
		for name, fn := range parsers {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s(%s) panic: %v", name, in, r)
					}
				}()
				fn(b)
			}()
		}
	}
}

// 남은 inode 를 읽을 수 있고, 모자람 판정이 바이트 / inode 어느 쪽이든 켜지는지 (파일 시스템에 inode 수가 없으면 -1)
func TestFreeInodes(t *testing.T) {
	n := freeInodes(t.TempDir())
	if n == 0 {
		t.Errorf("freeInodes = 0 (모르면 -1 이어야 함)")
	}
	f, err := newFetcher(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	f.Logf = nil
	f.LowDisk = true
	if !f.lowNow() {
		t.Error("LowDisk 인데 lowNow 가 거짓")
	}
}

// VRP 폭증 경고 : 20 % 넘게 늘 때만, 직전이 작으면 안 함
func TestVRPSurge(t *testing.T) {
	cases := []struct {
		prev, cur int
		want      bool
	}{
		{1000000, 1001000, false},
		{1000000, 1200000, false},
		{1000000, 1200001, true},
		{1000000, 5000000, true},
		{5000, 100000, false}, // 직전이 작음
		{1000000, 900000, false},
	}
	for _, c := range cases {
		if got := vrpSurge(c.prev, c.cur); got != c.want {
			t.Errorf("vrpSurge(%d, %d) = %v", c.prev, c.cur, got)
		}
	}
}
