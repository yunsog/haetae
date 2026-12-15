// SPDX-License-Identifier: Apache-2.0

package main

// ppshare.go : 같은 publication point 를 여러 CA 인증서가 가리킬 때 (같은 공개 키 / SKI / SIA) 다시 하는 일을 줄임.
//
// 해태는 경로마다 따로 판정함 (먼저 처리된 경로가 이기는 경쟁이 없게, confirming_ca_test.go). 그런데 이대로면
// 공격자가 남의 키 / SIA 를 넣은 인증서를 N 장 내면 그 publication point 를 N 번 다시 검증 (11-22 측정 : 객체 49k 짜리
// 하나에 가짜 1 장당 약 4 초, 거부 기록도 객체 수만큼) = 회차를 멈추게 할 수 있음.
//
// 그래서 같은 열쇠 (ppShareKey) 로 들어온 경로를 셈 :
//   - 1 번째 : 지금까지처럼 전부 처리
//   - 2 번째 : 전부 처리하면서 색인 (ppIndex) 을 만듦 = 파일마다 경로와 무관한 결과 (파싱, 서명, 폐기, 기간) 와
//     경로 자원과 비교할 자원 (인증서 / EE 의 자원 확장, ROA 접두어)
//   - 3 번째부터 : publication point 를 다시 읽지 않고, 색인으로 이 경로의 자원 안에 드는 파일만 다시 처리.
//     나머지 (어차피 자원 밖이라 거부될 것) 는 경고 한 줄로 묶음
//
// 색인은 2 번째 경로가 온 publication point 만 만듦 (평소에는 거의 없음 = 메모리 그대로).
// 최악 (모든 publication point 에 가짜) 이 전체 검증 두 번.

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// ppShare : 열쇠 하나에 들어온 경로들
type ppShare struct {
	n     int           // 들어온 경로 수
	ready chan struct{} // 2 번째 경로가 끝나면 닫힘 (그 뒤 idx / err 를 읽음)
	idx   *ppIndex      // 색인 (nil = 없음 : 2 번째 경로가 panic 등으로 못 끝냄 -> 3 번째부터도 전부 처리)
	err   error         // 2 번째 경로에서 publication point 가 틀림 (경로와 무관)
}

// ppIndex : 2 번째 경로가 확인한 publication point
type ppIndex struct {
	mft      *rpkiManifest
	mftDER   []byte
	crl      *rpkiCRL
	crlURI   string
	fallback bool
	files    []ppFile
}

// ppFile : 나열된 파일 하나 (내용은 들고 있지 않음, 다시 처리할 때 path 에서 읽고 해시 확인)
type ppFile struct {
	name, uri, path, ext string
	hash                 [32]byte
	skip                 bool        // 경로와 무관하게 거부 (파싱 / 서명 / 폐기 / 기간), CRL, 모르는 확장자
	ips                  ipResources // 인증서 / EE 의 자원 확장 그대로 (inherit 포함)
	as                   asResources
	vrps                 []vrp // ROA 접두어 (roaCovered 를 경로 자원으로 다시 봄)
}

// ppShareKey : 경로와 무관한 결과가 같은 CA 들의 열쇠.
// CA 인증서는 파싱 때 keyUsage / basicConstraints 가 정해진 값이라 서명 확인 결과는 공개 키에만 달림.
// SKI = 아래 객체 AKI 와 비교, notify / manifest / Base = 읽는 곳 (Base 는 저장소 폴더)
func ppShareKey(ctx *caCtx) string {
	c := ctx.Cert
	h := sha256.New()
	for _, b := range [][]byte{c.X509.RawSubjectPublicKeyInfo, c.SKI, []byte(c.Notify), []byte(c.Manifest), []byte(ctx.Base)} {
		h.Write(b)
		h.Write([]byte{0})
	}
	return string(h.Sum(nil))
}

// ppResKey : 같은 publication point (ppShareKey) + TA + 실제 자원 = 처리 결과가 같은 경로 (체인 시각만 다름).
// 12-15 : 같은 키의 CA 인증서 n 장이 층마다 inherit 로 자원을 물려받으면 이런 경로가 n 개씩 생겨, 자식 n 장을
// n 번씩 다시 처리 = 층마다 n^3 (quad_test.go TestMultiIssuerLayers, n = 64 / 4 층 = 7 초, 공격자가 낸 인증서는 n x 층 수)
func ppResKey(ctx *caCtx) string {
	h := sha256.New()
	h.Write([]byte(ppShareKey(ctx)))
	h.Write([]byte(ctx.TA))
	h.Write([]byte{0})
	writeResources(h, ctx.IPs, ctx.ASs)
	return string(h.Sum(nil))
}

// maxResRedo : 같은 ppResKey 로 다시 온 경로를 다시 처리하는 횟수 (만료가 더 늦을 때만). 공격자가 만료를 점점 늦춰
// 내도 많아야 이만큼
const maxResRedo = 2

// resSeen : ppResKey 하나에 처리한 경로의 가장 늦은 만료 + 다시 처리한 횟수
type resSeen struct {
	exp  time.Time
	redo int
}

// sameResources : 이 경로를 건너뛸지. 처음이거나, 만료가 더 늦고 다시 처리한 횟수가 남았으면 false (처리함).
// 건너뛰어도 VRP / 자식 CA 는 앞 경로가 같은 것을 냄 (자원 / publication point / TA 가 같음). 다른 것은 만료 시각뿐이고,
// 같은 자원으로 경로를 만들 수 있는 것은 그 자원을 인증받은 CA 뿐이라 남의 결과를 가리지 못함
func (v *validator) sameResources(ctx *caCtx) bool {
	k := ppResKey(ctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ppRes == nil {
		v.ppRes = map[string]*resSeen{}
	}
	rs := v.ppRes[k]
	switch {
	case rs == nil:
		v.ppRes[k] = &resSeen{exp: ctx.Expires}
		return false
	case ctx.Expires.After(rs.exp) && rs.redo < maxResRedo:
		rs.exp = ctx.Expires
		rs.redo++
		return false
	}
	return true
}

// sharePP : 이 경로가 열쇠의 몇 번째인지
func (v *validator) sharePP(ctx *caCtx) (*ppShare, int) {
	k := ppShareKey(ctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ppShares == nil {
		v.ppShares = map[string]*ppShare{}
	}
	sh := v.ppShares[k]
	if sh == nil {
		sh = &ppShare{ready: make(chan struct{})}
		v.ppShares[k] = sh
	}
	sh.n++
	return sh, sh.n
}

// waitShared : 2 번째 경로가 끝날 때까지 기다림. 기다리는 동안은 동시 처리 자리 (sem) 를 내놓음
// (가짜 여럿이 자리를 다 잡고 기다리면 다른 CA 가 멈춤)
func (v *validator) waitShared(sh *ppShare) {
	<-v.sem
	<-sh.ready
	v.sem <- struct{}{}
}

// newPPIndex : 2 번째 경로의 publication point 로 색인 틀을 만듦 (파일별 결과는 처리하면서 note 로 채움)
func newPPIndex(pp *pubPoint, fallback bool) *ppIndex {
	ix := &ppIndex{mft: pp.mft, mftDER: pp.mftDER, crl: pp.crl, crlURI: pp.crlURI, fallback: fallback}
	hash := map[string][32]byte{}
	for _, mf := range pp.mft.Files {
		hash[mf.Name] = mf.Hash
	}
	for _, f := range pp.files {
		ix.files = append(ix.files, ppFile{name: f.Name, uri: f.URI, path: pp.paths[f.Name], hash: hash[f.Name],
			ext: strings.TrimPrefix(filepath.Ext(f.Name), "."), skip: true})
	}
	return ix
}

// noteCert / noteSigned : 경로와 무관한 검사를 통과한 파일의 자원을 색인에 적음 (note = nil 이면 색인 안 만드는 중)
func (f *ppFile) noteCert(c *rpkiCert) {
	if f != nil {
		f.skip, f.ips, f.as = false, c.IPs, c.ASs
	}
}

func (f *ppFile) noteSigned(ee *rpkiCert, roa *rpkiROA) {
	if f != nil {
		f.skip, f.ips, f.as = false, ee.IPs, ee.ASs
		if roa != nil {
			f.vrps = roa.VRPs
		}
	}
}

// relevant : 이 경로에서 자원 검사를 통과할 파일인지 (processCert / processSigned 의 resolveResources + roaCovered 와 같은 판정)
func (f *ppFile) relevant(ctx *caCtx) bool {
	if f.skip {
		return false
	}
	ips, _, err := resolveResources(&rpkiCert{IPs: f.ips, ASs: f.as}, ctx)
	if err != nil {
		return false
	}
	if f.vrps != nil {
		return roaCovered(&rpkiROA{VRPs: f.vrps}, ips) == nil
	}
	return true
}

// processShared : 3 번째부터의 경로. 색인으로 이 경로의 자원 안에 드는 파일만 다시 처리
func (v *validator) processShared(ctx caCtx, sh *ppShare) {
	c := ctx.Cert
	if sh.err != nil {
		v.reject("mft", c.Manifest, ctx.TA, ctx.URI, fmt.Errorf("no valid manifest available: %w", sh.err))
		v.addUnsafe(ctx.URI, ctx.IPs)
		return
	}
	ix := sh.idx
	if v.ValidDir != "" {
		v.noteMftName(c)
	}
	v.caStart(&ctx, ix.mft, ix.mftDER, ix.crl, ix.crlURI, ix.fallback)
	ch := v.chainOf(&ctx, ix.mft, ix.crl)
	ctx.memo = v.memoPrefix(c, ix.crl, ix.crlURI)

	skipped := 0
	var ms memoStat
	for i := range ix.files {
		f := &ix.files[i]
		if !f.relevant(&ctx) {
			skipped++
			continue
		}
		data, err := readObject(f.path)
		if err == nil && sha256.Sum256(data) != f.hash {
			err = fmt.Errorf("listed file %s: changed since manifest check", f.name)
		}
		if err != nil {
			v.reject(f.ext, f.uri, ctx.TA, ctx.URI, err)
			continue
		}
		ms.add(v.processFile(&ctx, ix.crl, ix.crlURI, mftEntry{f.name, f.uri, data, f.hash}, f.ext, ch, nil))
	}
	v.memoWarn(&ctx, ms, len(ix.files))
	if skipped > 0 {
		v.warn("publication point shared by several CA certificates, objects outside resources skipped",
			fmt.Sprintf("%s via %s: %d of %d", c.Manifest, ctx.URI, skipped, len(ix.files)))
	}
}
