// SPDX-License-Identifier: Apache-2.0

package main

// slurm.go : SLURM (RFC 8416) 로컬 예외 (결정 D2)
//
// 운용자가 검증 결과를 직접 고치는 JSON 파일
//   validationOutputFilters : 빼기  (prefixFilters / bgpsecFilters / aspaFilters)
//   locallyAddedAssertions  : 더하기 (prefixAssertions / bgpsecAssertions / aspaAssertions)
// slurmVersion 1 = RFC 8416 (aspa* 없음), 2 = draft-ietf-sidrops-aspa-slurm-04 (aspaFilters / aspaAssertions 둘 다 있어야 함,
// 비어 있어도 됨). 11-18 전에는 1 에 aspa* 를 적고 키 이름도 달랐음 (customer_asid / provider_set) -> -04 대로 바꿈
// 파일이 없으면 (nil) 아무것도 안 함.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"time"
)

type slurmPrefixFilter struct {
	Prefix  string  `json:"prefix,omitempty"`
	ASN     *uint32 `json:"asn,omitempty"`
	Comment string  `json:"comment,omitempty"`

	pfx netip.Prefix
}

type slurmBGPsecFilter struct {
	ASN     *uint32 `json:"asn,omitempty"`
	SKI     string  `json:"SKI,omitempty"` // RFC 8416 : base64url (padding 없음)
	Comment string  `json:"comment,omitempty"`

	ski []byte
}

type slurmASPAFilter struct {
	Customer *uint32 `json:"customerAsn"` // 필수 (없으면 0 이 되지 않게 포인터)
	Comment  string  `json:"comment,omitempty"`
}

type slurmPrefixAssertion struct {
	ASN       *uint32 `json:"asn"` // 필수 (없으면 0 = AS0 이 되지 않게 포인터. AS0 을 뜻하면 "asn": 0 을 적음)
	Prefix    string  `json:"prefix"`
	MaxLength int     `json:"maxPrefixLength,omitempty"`
	Comment   string  `json:"comment,omitempty"`
}

type slurmBGPsecAssertion struct {
	ASN     *uint32 `json:"asn"` // 필수
	SKI     string  `json:"SKI"`
	Key     string  `json:"routerPublicKey"`
	Comment string  `json:"comment,omitempty"`
}

type slurmASPAAssertion struct {
	Customer  *uint32  `json:"customerAsn"`  // 필수
	Providers []uint32 `json:"providerAsns"` // 필수, 오름차순, 중복 없음, customer 제외 (-04 3.2 장)
	Comment   string   `json:"comment,omitempty"`
}

type slurmFile struct {
	Version int `json:"slurmVersion"`
	Filters struct {
		Prefix []slurmPrefixFilter `json:"prefixFilters"`
		BGPsec []slurmBGPsecFilter `json:"bgpsecFilters"`
		ASPA   []slurmASPAFilter   `json:"aspaFilters"` // nil = 키 없음, [] = 빈 목록
	} `json:"validationOutputFilters"`
	Asserts struct {
		Prefix []slurmPrefixAssertion `json:"prefixAssertions"`
		BGPsec []slurmBGPsecAssertion `json:"bgpsecAssertions"`
		ASPA   []slurmASPAAssertion   `json:"aspaAssertions"`
	} `json:"locallyAddedAssertions"`
}

// b64url : RFC 8416 의 SKI / 공개키 = base64url, padding 없음 (있어도 받음)
func b64url(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

func loadSLURM(path string) (*slurmFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s slurmFile
	// 모르는 칸 (오타) 은 오류 : 조용히 무시하면 필터가 넓어지거나 AS0 이 추가됨 (12-05)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("SLURM JSON: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("SLURM JSON: data after the top-level object")
	}
	if err := s.checkASPA(); err != nil {
		return nil, err
	}
	for i := range s.Filters.Prefix {
		f := &s.Filters.Prefix[i]
		if f.Prefix == "" && f.ASN == nil {
			return nil, fmt.Errorf("prefixFilter without prefix and asn")
		}
		if f.Prefix != "" {
			if f.pfx, err = netip.ParsePrefix(f.Prefix); err != nil || f.pfx != f.pfx.Masked() {
				return nil, fmt.Errorf("prefixFilter bad prefix %q", f.Prefix)
			}
		}
	}
	for i := range s.Filters.BGPsec {
		f := &s.Filters.BGPsec[i]
		if f.SKI == "" && f.ASN == nil {
			return nil, fmt.Errorf("bgpsecFilter without SKI and asn")
		}
		if f.SKI != "" {
			if f.ski, err = b64url(f.SKI); err != nil || len(f.ski) != 20 {
				return nil, fmt.Errorf("bgpsecFilter bad SKI %q", f.SKI)
			}
		}
	}
	for i, a := range s.Asserts.Prefix {
		if a.ASN == nil {
			return nil, fmt.Errorf("prefixAssertion #%d without asn", i+1)
		}
		p, err := netip.ParsePrefix(a.Prefix)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("prefixAssertion bad prefix %q", a.Prefix)
		}
		if a.MaxLength != 0 && (a.MaxLength < p.Bits() || a.MaxLength > p.Addr().BitLen()) {
			return nil, fmt.Errorf("prefixAssertion bad maxPrefixLength %d", a.MaxLength)
		}
	}
	for i, a := range s.Asserts.BGPsec {
		if err := checkBGPsecAssertion(a); err != nil {
			return nil, fmt.Errorf("bgpsecAssertion #%d: %w", i+1, err)
		}
	}
	return &s, nil
}

// checkBGPsecAssertion : asn 필수, routerPublicKey = ECDSA P-256 SubjectPublicKeyInfo (RFC 8208 / 8209),
// SKI = 그 공개 키 비트의 SHA-1 (RFC 6487 4.8.2 와 같은 규칙)
func checkBGPsecAssertion(a slurmBGPsecAssertion) error {
	if a.ASN == nil {
		return fmt.Errorf("without asn")
	}
	ski, err := b64url(a.SKI)
	if err != nil || len(ski) != 20 {
		return fmt.Errorf("bad SKI (base64url, 20 bytes)")
	}
	key, err := b64url(a.Key)
	if err != nil || len(key) == 0 {
		return fmt.Errorf("bad routerPublicKey (base64url)")
	}
	pub, err := x509.ParsePKIXPublicKey(key)
	if err != nil {
		return fmt.Errorf("routerPublicKey is not a SubjectPublicKeyInfo: %v", err)
	}
	if pk, ok := pub.(*ecdsa.PublicKey); !ok || pk.Curve != elliptic.P256() {
		return fmt.Errorf("routerPublicKey is not ECDSA P-256")
	}
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(key, &spki); err != nil || len(rest) != 0 {
		return fmt.Errorf("routerPublicKey: bad SubjectPublicKeyInfo")
	}
	if h := sha1.Sum(spki.PublicKey.Bytes); !bytes.Equal(h[:], ski) {
		return fmt.Errorf("SKI is not the SHA-1 of routerPublicKey")
	}
	return nil
}

// checkASPA : 판에 따른 aspa* 키 (1 = 없어야, 2 = 있어야) 와 -04 3 장 규칙
func (s *slurmFile) checkASPA() error {
	hasF, hasA := s.Filters.ASPA != nil, s.Asserts.ASPA != nil
	switch s.Version {
	case 1:
		if hasF || hasA {
			return fmt.Errorf("SLURM version 1 with aspaFilters / aspaAssertions (use slurmVersion 2)")
		}
		return nil
	case 2:
		if !hasF || !hasA {
			return fmt.Errorf("SLURM version 2 needs aspaFilters and aspaAssertions")
		}
	default:
		return fmt.Errorf("SLURM version %d", s.Version)
	}
	for _, f := range s.Filters.ASPA {
		if f.Customer == nil {
			return fmt.Errorf("aspaFilter without customerAsn")
		}
	}
	for _, a := range s.Asserts.ASPA {
		if a.Customer == nil || len(a.Providers) == 0 {
			return fmt.Errorf("aspaAssertion without customerAsn / providerAsns")
		}
		for i, p := range a.Providers {
			if p == *a.Customer {
				return fmt.Errorf("aspaAssertion AS%d: customer in providerAsns", p)
			}
			if i > 0 && p <= a.Providers[i-1] {
				return fmt.Errorf("aspaAssertion AS%d: providerAsns not ascending / duplicate", *a.Customer)
			}
		}
	}
	return nil
}

// filterVRP : true = 이 VRP 를 뺌. 필터의 prefix 는 VRP prefix 를 포함하면 (같거나 더 넓으면) 해당
func (s *slurmFile) filterVRP(asn uint32, p netip.Prefix) bool {
	if s == nil {
		return false
	}
	for _, f := range s.Filters.Prefix {
		if f.ASN != nil && *f.ASN != asn {
			continue
		}
		if f.Prefix != "" && !(f.pfx.Addr().BitLen() == p.Addr().BitLen() && f.pfx.Bits() <= p.Bits() && f.pfx.Contains(p.Addr())) {
			continue
		}
		return true
	}
	return false
}

func (s *slurmFile) filterKey(asn uint32, ski []byte) bool {
	if s == nil {
		return false
	}
	for _, f := range s.Filters.BGPsec {
		if f.ASN != nil && *f.ASN != asn {
			continue
		}
		if f.ski != nil && hex.EncodeToString(f.ski) != hex.EncodeToString(ski) {
			continue
		}
		return true
	}
	return false
}

func (s *slurmFile) filterASPA(customer uint32) bool {
	if s == nil {
		return false
	}
	for _, f := range s.Filters.ASPA {
		if *f.Customer == customer {
			return true
		}
	}
	return false
}

// addAssertions : 로컬 추가분을 payloadSet 에 더함 (TA 이름 = "slurm")
func (s *slurmFile) addAssertions(p *payloadSet) {
	if s == nil {
		return
	}
	for _, a := range s.Asserts.Prefix {
		pf, _ := netip.ParsePrefix(a.Prefix)
		ml := a.MaxLength
		if ml == 0 {
			ml = pf.Bits()
		}
		k := vrpKey{*a.ASN, pf, ml, "slurm"}
		if _, ok := p.FullExp[k]; !ok {
			p.Full = append(p.Full, k)
		}
		p.FullExp[k] = p.Built.Add(24 * time.Hour)
		p.VRPs[rtrVRP{pf, uint8(ml), *a.ASN}] = true
	}
	for _, a := range s.Asserts.BGPsec {
		ski, _ := b64url(a.SKI)
		key, _ := b64url(a.Key)
		var k rtrKey
		copy(k.SKI[:], ski)
		k.ASN, k.SPKI = *a.ASN, string(key)
		p.Keys[k] = true
	}
	for _, a := range s.Asserts.ASPA {
		c := *a.Customer
		m := map[uint32]bool{}
		for _, x := range p.ASPAs[c] {
			m[x] = true
		}
		for _, x := range a.Providers { // customer 는 loadSLURM 에서 이미 거부
			m[x] = true
		}
		p.ASPAs[c] = mergedProviders(m)
	}
}

// runSLURMCheck : -slurm-check. 상주 해태가 회차마다 하는 것과 같은 검사 (loadSLURM) 를 파일 하나에만 함.
// 정상이면 항목 수를 보여 주고 0, 오류면 이유를 보여 주고 1
func runSLURMCheck(path string) int {
	s, err := loadSLURM(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "SLURM %s : 오류 : %v\n", path, err)
		return 1
	}
	fmt.Printf("SLURM %s : 정상 (slurmVersion %d)\n", path, s.Version)
	fmt.Printf("  빼기  : prefix %d, bgpsec %d, aspa %d\n", len(s.Filters.Prefix), len(s.Filters.BGPsec), len(s.Filters.ASPA))
	fmt.Printf("  더하기: prefix %d, bgpsec %d, aspa %d\n", len(s.Asserts.Prefix), len(s.Asserts.BGPsec), len(s.Asserts.ASPA))
	return 0
}
