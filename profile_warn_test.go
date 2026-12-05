// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

// v4 : IPv4 주소 4 개로 [Min, Max] 범위 (시험용)
func v4(min, max [4]byte) ipRange {
	var r ipRange
	copy(r.Min[:], min[:])
	copy(r.Max[:], max[:])
	return r
}

// TestIsPrefixRange : RFC 3779 2.2.3.7 의 의사 코드. prefix 로 쓸 수 있는 범위만 true
func TestIsPrefixRange(t *testing.T) {
	cases := []struct {
		r    ipRange
		want bool
	}{
		{v4([4]byte{10, 0, 0, 0}, [4]byte{10, 255, 255, 255}), true}, // 10.0.0.0/8
		{v4([4]byte{10, 0, 0, 0}, [4]byte{10, 0, 0, 0}), true},       // /32 하나
		{v4([4]byte{10, 0, 0, 0}, [4]byte{10, 0, 1, 255}), false},    // /23 아님 : 10.0.0.0-10.0.1.255 = /23 맞음 -> 아래 따로
		{v4([4]byte{10, 0, 1, 0}, [4]byte{10, 0, 2, 255}), false},    // 정렬이 안 맞아 prefix 불가
		{v4([4]byte{0, 0, 0, 0}, [4]byte{255, 255, 255, 255}), true}, // 0/0
	}
	cases[2].want = true // 10.0.0.0-10.0.1.255 = 10.0.0.0/23
	for i, c := range cases {
		if got := isPrefixRange(c.r, 4); got != c.want {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
	}
}

// TestIPNonCanon : 정렬 안 됨 / 붙은 범위는 이유가 나오고, 정규 형식은 ""
func TestIPNonCanon(t *testing.T) {
	a := v4([4]byte{10, 0, 0, 0}, [4]byte{10, 0, 0, 255})
	b := v4([4]byte{10, 0, 2, 0}, [4]byte{10, 0, 2, 255}) // a 와 사이가 뜸
	c := v4([4]byte{10, 0, 1, 0}, [4]byte{10, 0, 1, 255}) // a 바로 뒤
	if s := ipNonCanon([]ipRange{a, b}, 4); s != "" {
		t.Errorf("canonical: %q", s)
	}
	if s := ipNonCanon([]ipRange{b, a}, 4); s == "" {
		t.Error("not sorted: no reason")
	}
	if s := ipNonCanon([]ipRange{a, c}, 4); s == "" {
		t.Error("contiguous: no reason")
	}
	end := v4([4]byte{255, 255, 255, 0}, [4]byte{255, 255, 255, 255})
	if ipAdjacent(end.Max, a.Min, 4) { // 맨 끝 주소 + 1 은 되돌아가지 않음
		t.Error("wrap around")
	}
}

// TestASNonCanon : AS 식별자 정규 형식 (정렬 / 붙은 것은 하나로) 과 min == max
func TestASNonCanon(t *testing.T) {
	// asnum [0] { SEQUENCE { INTEGER 1, INTEGER 2 } } : 1 과 2 가 붙음
	der := []byte{0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
	r, err := parseASIdentifiers(der)
	if err != nil || r.NonCanon == "" {
		t.Errorf("contiguous: err %v reason %q", err, r.NonCanon)
	}
	// 1, 3 : 정규
	der = []byte{0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x03}
	if r, err = parseASIdentifiers(der); err != nil || r.NonCanon != "" || r.MinEqMax {
		t.Errorf("canonical: err %v %+v", err, r)
	}
	// 3, 1 : 정렬 안 됨
	der = []byte{0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01}
	if r, err = parseASIdentifiers(der); err != nil || r.NonCanon == "" {
		t.Errorf("unsorted: err %v reason %q", err, r.NonCanon)
	}
	// SEQUENCE { 5, 5 } : min == max 범위
	der = []byte{0x30, 0x0c, 0xa0, 0x0a, 0x30, 0x08, 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05}
	if r, err = parseASIdentifiers(der); err != nil || !r.MinEqMax {
		t.Errorf("min==max: err %v %+v", err, r)
	}
}

// TestProfileFieldChecks : 원시 DER 로 보는 AKI / CRLDP / 이름 검사가 위반을 잡고, 정상은 조용한지
func TestProfileFieldChecks(t *testing.T) {
	has := func(c *rpkiCert, sub string) bool {
		for _, w := range c.Warns {
			if strings.Contains(w, sub) {
				return true
			}
		}
		return false
	}
	// AKI : [0] keyIdentifier 만 = 정상, [1] 이 더 있으면 경고
	good := &rpkiCert{}
	good.checkAKIFields([]byte{0x30, 0x03, 0x80, 0x01, 0xaa})
	bad := &rpkiCert{}
	bad.checkAKIFields([]byte{0x30, 0x06, 0x80, 0x01, 0xaa, 0x82, 0x01, 0x05})
	if len(good.Warns) != 0 || !has(bad, "authorityCertIssuer") {
		t.Errorf("AKI: good %v bad %v", good.Warns, bad.Warns)
	}
	// CRLDP : DistributionPoint { [0] ... } = 정상, [1] reasons / [2] cRLIssuer 가 있으면 경고
	dp := func(kids ...byte) []byte {
		in := append([]byte{0x30, byte(len(kids))}, kids...)
		return append([]byte{0x30, byte(len(in))}, in...)
	}
	good, bad = &rpkiCert{}, &rpkiCert{}
	good.checkCRLDPFields(dp(0xa0, 0x00))
	bad.checkCRLDPFields(dp(0xa0, 0x00, 0x81, 0x02, 0x00, 0x01, 0xa2, 0x00))
	if len(good.Warns) != 0 || !has(bad, "reasons") || !has(bad, "cRLIssuer") {
		t.Errorf("CRLDP: good %v bad %v", good.Warns, bad.Warns)
	}
	// 이름 : CN 하나 (+ serialNumber 하나) = 정상, 다른 속성 / CN 둘 / CN 없음 = 경고
	name := func(n pkix.Name) []byte {
		der, err := asn1.Marshal(n.ToRDNSequence())
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	ok := &rpkiCert{}
	ok.checkName(name(pkix.Name{CommonName: "a", SerialNumber: "1"}), "subject")
	extra := &rpkiCert{}
	extra.checkName(name(pkix.Name{CommonName: "a", Organization: []string{"o"}}), "subject")
	none := &rpkiCert{}
	none.checkName(name(pkix.Name{SerialNumber: "1"}), "issuer")
	if len(ok.Warns) != 0 || !has(extra, "other attributes") || !has(none, "CommonName") {
		t.Errorf("name: ok %v extra %v none %v", ok.Warns, extra.Warns, none.Warns)
	}
	// 경고가 개수로 올라가는지 (warnSKI 가 c.Warns 를 냄)
	v := &validator{count: map[string]int{}, warnEx: map[string][]string{}}
	v.warnSKI(extra, "rsync://x/a.cer")
	if v.count["warn: profile: "+extra.Warns[0]] != 1 {
		t.Errorf("count %v", v.count)
	}
}
