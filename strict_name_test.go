package main

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"
)

// 이름 형식 (-strict) 시험용 : 이름 DER 을 손으로 만듦 (crypto/x509 의 pkix.Name 은 PrintableString 으로 쓸지 UTF8String 으로 쓸지
// 글자에 따라 정해 버려서, 같은 글자를 두 가지로 쓴 경우를 만들 수 없음)

// atv : 속성 하나 = SET { SEQUENCE { OID, 값 (tag 지정) } }
func atv(t *testing.T, oid asn1.ObjectIdentifier, tag int, val string) []byte {
	t.Helper()
	o, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	v, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: tag, Bytes: []byte(val)})
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(o, v...)})
	set, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: seq})
	return set
}

// nameDER : 속성들 -> Name (SEQUENCE OF RDN)
func nameDER(attrs ...[]byte) []byte {
	var body []byte
	for _, a := range attrs {
		body = append(body, a...)
	}
	b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body})
	return b
}

var (
	oidTCN     = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidTSerial = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidTOrg    = asn1.ObjectIdentifier{2, 5, 4, 10}
)

func TestNameFormErr(t *testing.T) {
	const prn, utf = asn1.TagPrintableString, asn1.TagUTF8String
	cases := []struct {
		name      string
		raw       []byte
		allowUTF8 bool
		want      string // 빈 값 = 통과, 아니면 오류 글에 들어 있어야 할 말
		typeErr   bool   // errNameType 인가 (경고 대상)
	}{
		{"CN + serialNumber 모두 PrintableString", nameDER(atv(t, oidTCN, prn, "A91FFE3F0000"), atv(t, oidTSerial, prn, "5B1AD82F")), false, "", false},
		{"CN 만 PrintableString", nameDER(atv(t, oidTCN, prn, "abc")), false, "", false},
		{"CN 이 UTF8String (거부된 ROA 의 발급자)", nameDER(atv(t, oidTCN, utf, "A91FFE3F0000"), atv(t, oidTSerial, prn, "5B1AD82F")), false, "CommonName", true},
		{"serialNumber 가 UTF8String", nameDER(atv(t, oidTCN, prn, "a"), atv(t, oidTSerial, utf, "1")), false, "serialNumber", true},
		{"CN 이 둘", nameDER(atv(t, oidTCN, prn, "a"), atv(t, oidTCN, prn, "b")), false, "multiple CommonName", false},
		{"serialNumber 가 둘", nameDER(atv(t, oidTCN, prn, "a"), atv(t, oidTSerial, prn, "1"), atv(t, oidTSerial, prn, "2")), false, "multiple serialNumber", false},
		{"CN 없음", nameDER(atv(t, oidTSerial, prn, "1")), false, "no CommonName", false},
		{"다른 속성 (O)", nameDER(atv(t, oidTCN, prn, "a"), atv(t, oidTOrg, prn, "o")), false, "besides", false},
		{"PrintableString 에 못 쓰는 글자 (_)", nameDER(atv(t, oidTCN, prn, "a_b")), false, "CommonName", true},
		{"PrintableString 에 못 쓰는 글자 (@)", nameDER(atv(t, oidTCN, prn, "a@b")), false, "CommonName", true},
		{"PrintableString 에 쓰는 글자 (공백 ' ( ) + , - . / : = ?)", nameDER(atv(t, oidTCN, prn, "a b'(c)+,-./:=?")), false, "", false},
		{"라우터 주체 : UTF8String 허용", nameDER(atv(t, oidTCN, utf, "router-1")), true, "", false},
		{"라우터 주체 : UTF8String 이라도 깨진 UTF-8 은 거부", nameDER(atv(t, oidTCN, utf, "\xff\xfe")), true, "CommonName", true},
		{"IA5String 은 어디서나 거부", nameDER(atv(t, oidTCN, asn1.TagIA5String, "a")), true, "CommonName", true},
	}
	for _, c := range cases {
		err := nameFormErr(c.raw, c.allowUTF8)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s : 통과해야 하는데 %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s : %q 오류여야 하는데 %v", c.name, c.want, err)
		case err != nil && errors.Is(err, errNameType) != c.typeErr:
			t.Errorf("%s : errNameType = %v 여야 함 (%v)", c.name, c.typeErr, err)
		}
	}
}

// checkNameForms : strict 면 거부, 아니면 문자열 종류 위반만 경고 (개수 / 다른 속성은 checkName 이 경고하므로 여기서는 조용히)
func TestCheckNameForms(t *testing.T) {
	const prn, utf = asn1.TagPrintableString, asn1.TagUTF8String
	good := nameDER(atv(t, oidTCN, prn, "A91F"), atv(t, oidTSerial, prn, "5B1A"))
	utf8Issuer := nameDER(atv(t, oidTCN, utf, "A91F"), atv(t, oidTSerial, prn, "5B1A"))
	twoCN := nameDER(atv(t, oidTCN, prn, "a"), atv(t, oidTCN, prn, "b"))
	t.Cleanup(func() { strictNames.Store(false) })

	mk := func(issuer, subject []byte, kind certKind) (*rpkiCert, *x509.Certificate) {
		return &rpkiCert{Kind: kind}, &x509.Certificate{RawIssuer: issuer, RawSubject: subject}
	}

	// 끔 (기본) : 통과하고, UTF8String 은 경고
	strictNames.Store(false)
	c, x := mk(utf8Issuer, good, kindEE)
	if err := c.checkNameForms(x); err != nil || len(c.Warns) != 1 || !strings.Contains(c.Warns[0], "issuer name") || !strings.Contains(c.Warns[0], "PrintableString") {
		t.Errorf("strict 끔 : 경고 하나 + 통과여야 함 : err=%v warns=%v", err, c.Warns)
	}
	c, x = mk(good, good, kindCA)
	if err := c.checkNameForms(x); err != nil || len(c.Warns) != 0 {
		t.Errorf("strict 끔, 정상 이름 : 조용히 통과여야 함 : err=%v warns=%v", err, c.Warns)
	}
	c, x = mk(twoCN, good, kindCA) // 개수 위반은 여기서 경고하지 않음 (checkName 몫)
	if err := c.checkNameForms(x); err != nil || len(c.Warns) != 0 {
		t.Errorf("strict 끔, CN 둘 : 여기서는 조용해야 함 : err=%v warns=%v", err, c.Warns)
	}
	// history strict_violations : 끄고도 위반 (CN 둘 / UTF8String) 은 NameViol, 정상은 아님. warnSKI 가 인증서마다 한 번 셈
	if !c.NameViol {
		t.Errorf("strict 끔, CN 둘 : NameViol 이어야 함")
	}
	ok, x := mk(good, good, kindCA)
	ok.checkNameForms(x)
	both, x := mk(utf8Issuer, utf8Issuer, kindEE) // issuer / subject 둘 다 위반이어도 1 건
	both.checkNameForms(x)
	v := &validator{count: map[string]int{}, warnEx: map[string][]string{}}
	v.warnSKI(ok, "rsync://x/ok.cer")
	v.warnSKI(c, "rsync://x/twocn.cer")
	v.warnSKI(both, "rsync://x/both.roa")
	if ok.NameViol || v.count["warn: "+warnStrict] != 2 {
		t.Errorf("strict_violations : 정상 NameViol=%v, 센 값 %d (2 여야 함)", ok.NameViol, v.count["warn: "+warnStrict])
	}

	// 켬 : 발급자 위반 = 거부 (거부된 ROA 의 EE 인증서와 같은 모양)
	strictNames.Store(true)
	c, x = mk(utf8Issuer, good, kindEE)
	if err := c.checkNameForms(x); err == nil || !strings.Contains(err.Error(), "issuer name (strict)") {
		t.Errorf("strict 켬 : 발급자 UTF8String 은 거부여야 함 : %v", err)
	}
	c, x = mk(good, good, kindEE)
	if err := c.checkNameForms(x); err != nil {
		t.Errorf("strict 켬, 정상 이름 : 통과여야 함 : %v", err)
	}
	c, x = mk(twoCN, good, kindCA)
	if err := c.checkNameForms(x); err == nil || !strings.Contains(err.Error(), "multiple CommonName") {
		t.Errorf("strict 켬 : CN 둘은 거부여야 함 : %v", err)
	}
	// 라우터 인증서 : 주체는 UTF8String 허용, 발급자는 아님
	c, x = mk(good, utf8Issuer, kindRouter)
	if err := c.checkNameForms(x); err != nil {
		t.Errorf("strict 켬, 라우터 주체 UTF8String : 통과여야 함 : %v", err)
	}
	c, x = mk(utf8Issuer, good, kindRouter)
	if err := c.checkNameForms(x); err == nil {
		t.Errorf("strict 켬, 라우터 발급자 UTF8String : 거부여야 함")
	}
	c, x = mk(good, utf8Issuer, kindCA) // CA 주체는 UTF8String 안 됨
	if err := c.checkNameForms(x); err == nil || !strings.Contains(err.Error(), "subject name (strict)") {
		t.Errorf("strict 켬, CA 주체 UTF8String : 거부여야 함 : %v", err)
	}
}
