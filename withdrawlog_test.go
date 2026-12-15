package main

import (
	"net/netip"
	"strings"
	"testing"
)

// explainWithdrawn : 빠진 VRP 를 옛 출처 폴더별로 세고, 새 결과의 manifest 상태를 붙임
func TestExplainWithdrawn(t *testing.T) {
	dirA, dirB := "rsync://h/repo/A/1/", "rsync://h/repo/B/1/"
	old := &queryView{VRPSrc: map[vrpKey][]vrpSource{}}
	var wdr []rtrVRP
	for i := 0; i < withdrawLogMin+20; i++ {
		dir := dirA
		if i%10 == 0 {
			dir = dirB
		}
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24)
		old.VRPSrc[vrpKey{ASN: 64500, Prefix: p, MaxLength: 24, TA: "arin"}] = []vrpSource{{URI: dir + "x.roa"}}
		wdr = append(wdr, rtrVRP{Prefix: p, MaxLength: 24, ASN: 64500})
	}
	nw := &queryView{Objects: []objInfo{
		{Type: "mft", URI: dirA + "a.mft", Status: "rejected", Reason: "manifest EE: certificate has expired"},
		{Type: "mft", URI: dirB + "b.mft", Status: "valid"},
	}}
	got := explainWithdrawn(old, nw, wdr, []string{"ripe", "arin"})
	if !strings.Contains(got, "108  "+dirA) || !strings.Contains(got, "certificate has expired") ||
		!strings.Contains(got, " 12  "+dirB) || !strings.Contains(got, "[mft valid]") {
		t.Errorf("설명이 이상함 :%s", got)
	}
	if strings.Index(got, dirA) > strings.Index(got, dirB) {
		t.Errorf("많은 폴더가 먼저여야 함 :%s", got)
	}
	// 적게 빠졌거나 옛 결과가 없으면 말 없음
	if explainWithdrawn(old, nw, wdr[:withdrawLogMin-1], []string{"arin"}) != "" || explainWithdrawn(nil, nw, wdr, nil) != "" {
		t.Errorf("조건 밖인데 설명을 냄")
	}
	if got := mftState(nw, "rsync://h/repo/C/"); got != "not in this run" {
		t.Errorf("없는 폴더 : %s", got)
	}
}
