// SPDX-License-Identifier: Apache-2.0

package main

// objmemo.go : 같은 키의 CA 인증서 여러 장이 서로 다른 manifest 로 같은 객체를 나열할 때 객체마다 한 번만 검사.
//
// 공격 ("quadratic complexity", ATHENE 12-14 메일) : 같은 키 (공개키 + SKI) 의 CA 인증서 N 장이 같은 폴더의
// manifest N 개 (이름만 다름) 를 가리키고, 모든 manifest 가 같은 객체 M 개를 나열. manifest 가 다르니 ppShareKey 가
// 갈라져 ppshare.go 가 막지 못하고, 경로마다 M 개를 파싱 + 서명 확인 두 번 (CMS, EE 발급) = N x M 번 (512 x 512 에 21 초).
// 객체가 자원 밖이면 거부 기록도 N x M, 자원 안 (자기 자원으로 CA 를 여러 장 낸 회원) 이면 정상 기록도 N x M.
//
// 그래서 같은 키의 경로가 둘 이상 나오면 그 키 아래 객체의 "경로와 무관한 결과" (파싱, 발급 확인, 폐기, 기간 =
// ppFile 의 skip 과 같은 범위) 를 열쇠 (키, CRL, 객체 해시, 확장자) 로 기억하고 다른 경로에서 다시 씀 :
//   - 경로와 무관하게 틀림, 또는 이 경로의 자원 밖 : 처리하지 않고 CA 마다 경고 한 줄로 묶음 (ppshare 와 같음)
//   - 이 경로의 자원 안 : 파싱 / 서명 확인 없이 경로별 처리만 (자원, VRP, 자식 CA). 서명 객체는 객체 기록 (objects) 을
//     처음 한 번만 남김 (VRP 출처 vrpSrc 는 경로마다). 자식 인증서는 기록도 경로마다 (자식 CA 를 경로마다 띄움, 같은 자원이면 seenCA 가 거름)
//
// 경로마다 남는 일은 manifest 읽기 + 파일 해시 + 표 찾기 (싼 일). 기억은 키당 경로가 둘 이상일 때만 (평소 거의 없음).
// CA 인증서는 파싱 때 keyUsage / basicConstraints 가 정해진 값이라 발급 확인 결과는 공개 키 + SKI 에만 달림 (ppShareKey 와 같은 이유)

import (
	"crypto/sha256"
	"fmt"
)

// objCheck : 객체 하나의 경로와 무관한 결과
type objCheck struct {
	file ppFile       // skip / 자원 (relevant 판정)
	cert *certCheck   // .cer
	sig  *signedCheck // 서명 객체
}

// certCheck : 자식 인증서의 파싱 + 발급 확인 결과
type certCheck struct {
	c   *rpkiCert
	err error
}

// signedCheck : 서명 객체의 파싱 + EE 발급 확인 결과 (summary 는 파싱 때 만든 것, 바꾸지 않고 복사해 씀)
type signedCheck struct {
	so      *signedObject
	roa     *rpkiROA
	aspa    *rpkiASPA
	tak     *rpkiTAK
	summary any
	err     error
}

// issuerKey : 같은 키 판정 = sha256(SubjectPublicKeyInfo, 0, SKI)
func issuerKey(c *rpkiCert) string {
	h := sha256.New()
	h.Write(c.X509.RawSubjectPublicKeyInfo)
	h.Write([]byte{0})
	h.Write(c.SKI)
	return string(h.Sum(nil))
}

// notePath : 이 키로 들어온 CA 경로를 셈 (processCA 가 중복 CA 를 거른 뒤 한 번)
func (v *validator) notePath(c *rpkiCert) {
	k := issuerKey(c)
	v.mu.Lock()
	v.keyPaths[k]++
	v.mu.Unlock()
}

// memoPrefix : 이 경로의 기억 열쇠 앞부분 (키, CRL URI, CRL 해시). "" = 이 키의 경로가 하나뿐 (기억 안 함).
// publication point 를 확인한 뒤 경로마다 한 번 (CRL 이 클 수 있어 파일마다 해시하지 않음)
func (v *validator) memoPrefix(c *rpkiCert, crl *rpkiCRL, crlURI string) string {
	k := issuerKey(c)
	v.mu.Lock()
	n := v.keyPaths[k]
	v.mu.Unlock()
	if n < 2 {
		return ""
	}
	cs := sha256.Sum256(crl.X509.Raw)
	return k + "\x00" + crlURI + "\x00" + string(cs[:])
}

// memoFor : 객체 하나의 열쇠와 기억된 결과 (없으면 nil). 해시는 manifest 와 맞춰 본 것 (다시 계산하지 않음)
func (v *validator) memoFor(ctx *caCtx, f mftEntry, ext string) (string, *objCheck) {
	k := ctx.memo + "\x00" + string(f.Hash[:]) + "\x00" + ext
	v.mu.Lock()
	defer v.mu.Unlock()
	return k, v.objMemo[k]
}

// memoPut : 처리를 끝낸 결과를 적음 (동시에 둘이 처리했으면 나중 것, 결과는 같음)
func (v *validator) memoPut(k string, m *objCheck) {
	v.mu.Lock()
	v.objMemo[k] = m
	v.mu.Unlock()
}

// copyNote : 기억된 결과를 ppshare 색인 칸에 (이름 / 경로 / 해시는 그대로)
func (f *ppFile) copyNote(m *ppFile) {
	if f != nil {
		f.skip, f.ips, f.as, f.vrps = m.skip, m.ips, m.as, m.vrps
	}
}

// memoSeen : processFile 이 본 객체가 기억에 있었는지
type memoSeen int

const (
	memoNew     memoSeen = iota // 기억 없음 (처음 보거나 기억 안 하는 경로) = 보통 처리
	memoSkipped                 // 경로와 무관하게 틀림, 또는 이 경로의 자원 밖 = 처리 안 함
	memoRepeat                  // 이 경로의 자원 안 = 파싱 / 서명 확인 없이 처리
)

// memoStat : CA 하나에서 기억으로 줄인 수
type memoStat struct{ skipped, repeat int }

func (s *memoStat) add(seen memoSeen) {
	switch seen {
	case memoSkipped:
		s.skipped++
	case memoRepeat:
		s.repeat++
	}
}

// memoWarn : 기억으로 줄인 객체 수 (CA 마다 한 줄)
func (v *validator) memoWarn(ctx *caCtx, s memoStat, total int) {
	if s.skipped > 0 {
		v.warn("objects listed under several CA certificates with the same key, objects outside resources skipped",
			fmt.Sprintf("%s via %s: %d of %d", ctx.Cert.Manifest, ctx.URI, s.skipped, total))
	}
	if s.repeat > 0 {
		v.warn("objects listed under several CA certificates with the same key, checked once",
			fmt.Sprintf("%s via %s: %d of %d", ctx.Cert.Manifest, ctx.URI, s.repeat, total))
	}
}
