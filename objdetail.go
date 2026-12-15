// SPDX-License-Identifier: Apache-2.0

package main

// objdetail.go : 객체 하나를 uri= 로 물을 때만 더하는 상세 (12-08 장승 요청, 객체 상세 화면)
//
// 파일 목록 (mft) / 폐기 목록 (CRL) 은 객체마다 수십 ~ 수만 건이라 메모리에 두지 않음 (objects 는 약 110 만 개 상주).
// 요청 때 캐시에서 그 객체 파일을 읽어 파싱 : RRDP 폴더 / rsync 폴더 / TA 폴더 중 sha256 이 같은 것만 씀.
// 못 찾으면 detail_error 한 줄 (원래 summary 는 그대로). 응답은 summary 를 복사해 칸을 더한 것 (원본 안 건드림).
//   인증서 (cer) : issuer / subject {cn, cn_type, serialNumber, serialNumber_type, other_attrs}, serial / ski / aki
//   서명 객체 (roa asa gbr spl tak) : ee {serial, ski, aki, not_before, not_after, issuer, subject}
//   mft : number, ee, files_list [{name, sha256, file, object}]
//   crl : crl_number, revoked_total, revoked_list [{serial, date}] (revoked_limit / revoked_offset / revoked_serial)

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxDetailFile    = maxObjectSize // 읽는 파일 상한 (검증과 같음)
	maxDetailFiles   = 20000         // files_list 한 응답의 상한 (manifest 는 이보다 클 수 있음)
	defaultRevLimit  = 1000
	maxRevLimit      = 5000
	detailHashBudget = 64 << 20 // files_list 의 file 상태를 보려고 읽는 바이트 합 상한
)

// nameStringType : 이름 속성 값의 문자열 형식 이름
func nameStringType(n derNode) string {
	if n.Class != classUniversal {
		return fmt.Sprintf("tag %d/%d", n.Class, n.Tag)
	}
	switch n.Tag {
	case tagPrintableString:
		return "PrintableString"
	case tagUTF8String:
		return "UTF8String"
	case tagIA5String:
		return "IA5String"
	case 20:
		return "TeletexString"
	case 28:
		return "UniversalString"
	case 30:
		return "BMPString"
	}
	return fmt.Sprintf("tag %d", n.Tag)
}

// nameDetail : X.509 이름 (DER) -> {cn, cn_type, serialNumber, serialNumber_type, other_attrs}. 읽지 못하면 nil
// 문자열은 그대로 (PrintableString 이 아닌 글자도 UTF-8 로 보이는 대로, 제어 문자는 ? 로)
func nameDetail(raw []byte) map[string]any {
	top, err := derOne(raw)
	if err != nil {
		return nil
	}
	rdns, err := derChildren(top, 32)
	if err != nil {
		return nil
	}
	m := map[string]any{}
	var others []string
	for _, rdn := range rdns {
		atvs, err := derChildren(rdn, 32)
		if err != nil {
			return nil
		}
		for _, atv := range atvs {
			f, err := derChildren(atv, 2)
			if err != nil || len(f) != 2 {
				return nil
			}
			oid, err := derOIDOf(f[0])
			if err != nil {
				return nil
			}
			val := strings.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f {
					return '?'
				}
				return r
			}, string(f[1].Body))
			switch {
			case oid.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}):
				m["cn"], m["cn_type"] = val, nameStringType(f[1])
			case oid.Equal(asn1.ObjectIdentifier{2, 5, 4, 5}):
				m["serialNumber"], m["serialNumber_type"] = val, nameStringType(f[1])
			default:
				others = append(others, oid.String())
			}
		}
	}
	if len(others) > 0 {
		m["other_attrs"] = others
	}
	return m
}

// certDetail : 인증서 (RPKI 프로파일 검사 없이 x509 만) 의 식별 정보
func certDetail(x *x509.Certificate) map[string]any {
	m := map[string]any{
		"serial":     fmt.Sprintf("%X", x.SerialNumber),
		"not_before": x.NotBefore,
		"not_after":  x.NotAfter,
	}
	if len(x.SubjectKeyId) > 0 {
		m["ski"] = fmt.Sprintf("%X", x.SubjectKeyId)
	}
	if len(x.AuthorityKeyId) > 0 {
		m["aki"] = fmt.Sprintf("%X", x.AuthorityKeyId)
	}
	if n := nameDetail(x.RawIssuer); n != nil {
		m["issuer"] = n
	}
	if n := nameDetail(x.RawSubject); n != nil {
		m["subject"] = n
	}
	return m
}

// readDetailFile : 후보 폴더들에서 uri 의 파일을 찾아 sha256 이 같은 첫 것을 돌려줌 (want 가 "" 이면 처음 있는 것)
func readDetailFile(bases []string, uri, want string) ([]byte, string) {
	rel := strings.TrimPrefix(strings.TrimPrefix(uri, "rsync://"), "https://")
	if rel == uri || strings.Contains(rel, "..") || strings.ContainsRune(rel, 0) {
		return nil, ""
	}
	for _, b := range bases {
		p := filepath.Join(b, filepath.FromSlash(path.Clean("/"+rel)))
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxDetailFile {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if want == "" || objHash(data) == want {
			return data, filepath.Dir(p)
		}
	}
	return nil, ""
}

// detailBases : 객체 파일이 있을 만한 캐시 폴더 (발행 CA 의 RRDP 폴더, rsync 폴더). 발행 CA 가 없는 TA 는 ta/ 아래 폴더들
func (d *daemon) detailBases(view *queryView, o *objInfo) []string {
	cache := d.cfg.CacheDir
	var bases []string
	if p := view.object(o.Parent); p != nil && o.Parent != "" {
		if m, ok := p.Summary.(map[string]any); ok {
			if n, _ := m["notify"].(string); n != "" {
				dir, _ := rrdpPaths(cache, n)
				bases = append(bases, dir)
			}
		}
	}
	bases = append(bases, filepath.Join(cache, "rsync"))
	return bases
}

// findTAFile : TA 인증서 (TAL 의 URI 는 캐시 모양과 달라 ta/<이름>/ 아래에서 sha256 으로 찾음)
func (d *daemon) findTAFile(want string) []byte {
	dirs, _ := os.ReadDir(filepath.Join(d.cfg.CacheDir, "ta"))
	for _, de := range dirs {
		files, _ := os.ReadDir(filepath.Join(d.cfg.CacheDir, "ta", de.Name()))
		for _, fe := range files {
			p := filepath.Join(d.cfg.CacheDir, "ta", de.Name(), fe.Name())
			if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Size() > maxDetailFile {
				continue
			}
			if data, err := os.ReadFile(p); err == nil && objHash(data) == want {
				return data
			}
		}
	}
	return nil
}

// revokedQuery : uri= 단건의 CRL 폐기 목록 조건
type revokedQuery struct {
	Limit, Offset int
	Serial        string // 대문자 hex (비면 전체)
}

func parseRevokedQuery(r *http.Request) (revokedQuery, error) {
	q := revokedQuery{}
	var err error
	if q.Limit, err = queryInt(r, "revoked_limit", defaultRevLimit, 1, maxRevLimit); err != nil {
		return q, err
	}
	if q.Offset, err = queryInt(r, "revoked_offset", 0, 0, 1<<30); err != nil {
		return q, err
	}
	if s := r.URL.Query().Get("revoked_serial"); s != "" {
		n, ok := new(big.Int).SetString(strings.TrimPrefix(strings.ToLower(s), "0x"), 16)
		if !ok || n.Sign() < 0 || len(s) > 64 {
			return q, fmt.Errorf("bad revoked_serial")
		}
		q.Serial = fmt.Sprintf("%X", n)
	}
	return q, nil
}

// objectDetail : o 의 상세 칸. 돌려주는 것을 summary 에 합침. 못 구하면 {"detail_error": ...}
func (d *daemon) objectDetail(view *queryView, o *objInfo, rq revokedQuery) map[string]any {
	var data []byte
	var dir string
	if o.SHA256 == "" {
		return map[string]any{"detail_error": "no sha256 (object file not identified)"}
	}
	if m, _ := o.Summary.(map[string]any); o.Type == "cer" && o.Parent == "" && m != nil && m["kind"] == "TA" {
		data = d.findTAFile(o.SHA256)
	} else {
		data, dir = readDetailFile(d.detailBases(view, o), o.URI, o.SHA256)
	}
	if data == nil {
		return map[string]any{"detail_error": "object file not in cache (changed or removed)"}
	}
	var m map[string]any
	var err error
	switch o.Type {
	case "cer":
		var x *x509.Certificate
		if x, err = x509.ParseCertificate(data); err == nil {
			m = certDetail(x)
		}
	case "crl":
		m, err = crlDetail(data, rq)
	case "mft":
		m, err = d.mftDetail(view, o, data, dir)
	case "roa", "asa", "gbr", "spl", "tak":
		m, err = eeDetail(data, signedOID(o.Type))
	}
	if err != nil {
		return map[string]any{"detail_error": publicMsg(err.Error(), d.cfg.CacheDir)}
	}
	return m
}

func signedOID(ext string) asn1.ObjectIdentifier {
	switch ext {
	case "roa":
		return oidCTROA
	case "asa":
		return oidCTASPA
	case "gbr":
		return oidCTGhostbusters
	case "spl":
		return oidCTSPL
	case "tak":
		return oidCTTAK
	}
	return oidCTManifest
}

// eeDetail : 서명 객체의 EE 인증서 {ee: ...}
func eeDetail(data []byte, oid asn1.ObjectIdentifier) (map[string]any, error) {
	so, err := parseSignedObject(data, oid)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ee": certDetail(so.EE.X509)}, nil
}

// crlDetail : CRL number + 폐기 목록 (조건에 맞는 쪽 한 쪽)
func crlDetail(data []byte, rq revokedQuery) (map[string]any, error) {
	rl, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, err
	}
	m := map[string]any{"revoked_total": len(rl.RevokedCertificateEntries)}
	if rl.Number != nil {
		m["crl_number"] = rl.Number.String()
	}
	type rev struct {
		Serial string    `json:"serial"`
		Date   time.Time `json:"date"`
	}
	list := []rev{}
	match := 0
	for _, e := range rl.RevokedCertificateEntries {
		s := fmt.Sprintf("%X", e.SerialNumber)
		if rq.Serial != "" && s != rq.Serial {
			continue
		}
		if match >= rq.Offset && len(list) < rq.Limit {
			list = append(list, rev{s, e.RevocationTime})
		}
		match++
	}
	m["revoked_matched"], m["revoked_offset"], m["revoked_list"] = match, rq.Offset, list
	return m, nil
}

// mftDetail : manifest 번호 + EE + 파일 목록. 각 항목 = 이름 / 해시 (manifest 에 적힌 것) / file (폴더의 실제 파일 : ok, hash_mismatch,
// missing, not_checked) / object (그 파일의 검증 결과 valid, rejected, 기록 없으면 빈 글자)
func (d *daemon) mftDetail(view *queryView, o *objInfo, data []byte, dir string) (map[string]any, error) {
	mft, err := parseManifest(data)
	if err != nil {
		return nil, err
	}
	type ent struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		File   string `json:"file"`
		Object string `json:"object,omitempty"`
	}
	base := path.Dir(o.URI)
	list := make([]ent, 0, len(mft.Files))
	budget := int64(detailHashBudget)
	for i, f := range mft.Files {
		if i >= maxDetailFiles {
			break
		}
		e := ent{Name: f.Name, SHA256: hex.EncodeToString(f.Hash[:]), File: "not_checked"}
		p := filepath.Join(dir, f.Name)
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			e.File = "missing"
		} else if st.Size() <= budget {
			budget -= st.Size()
			if b, err := os.ReadFile(p); err == nil {
				e.File = "ok"
				if sha256.Sum256(b) != f.Hash {
					e.File = "hash_mismatch"
				}
			}
		}
		if c := view.object(base + "/" + f.Name); c != nil {
			e.Object = c.Status
		}
		list = append(list, e)
	}
	return map[string]any{
		"number":     mft.Number.String(),
		"ee":         certDetail(mft.EE.X509),
		"files_list": list, "files_truncated": len(mft.Files) > len(list),
	}, nil
}

// withDetail : summary 를 복사해 상세 칸을 더한 객체 (원본 objInfo 는 그대로)
func withDetail(o *objInfo, extra map[string]any) objInfo {
	c := *o
	m := map[string]any{}
	if s, ok := o.Summary.(map[string]any); ok {
		for k, v := range s {
			m[k] = v
		}
	}
	for k, v := range extra {
		m[k] = v
	}
	c.Summary = m
	return c
}
