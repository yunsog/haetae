// SPDX-License-Identifier: Apache-2.0

package main

// validate.go : 검증 트리 (2 단계)
//
// TAL -> TA 인증서 -> (CA 마다) manifest -> CRL + 나열된 파일 -> 자식 CA 는 같은 일을 반복
//
// CA 하나 (publication point) 처리 순서
//   1. manifest 읽기 / 파싱, EE 서명 (CA 키), 시각 (thisUpdate <= now <= nextUpdate)
//   2. manifest 의 CRL (정확히 1 개) : 해시, 서명, 시각
//   3. 나열된 파일 전부 해시 확인 -> 하나라도 없거나 다르면 CA 전체 버림 (RFC 9286, 결정 A1)
//   4. 파일마다 : 서명 (CA 키), AKI, 폐기 여부, 유효기간, 자원 포함 (inherit 풀어서 부모 ⊆)
//      .cer = 자식 CA (다시 1 부터) 또는 라우터 키, .roa .asa .spl .gbr .tak = 서명 객체
// 실패는 그 객체 (또는 그 CA) 만. panic 도 그 CA 만 실패.
// 확신 없는 규칙 (AIA / signedObject 위치 일치 등) 은 우선 경고로 세고 rpki-client 와 비교해서 정함.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
)

// CA 깊이 상한 (B3). 실제 최대는 10 안쪽
const maxCADepth = 32

// caCtx : 처리할 CA 하나와 위에서 물려받은 것
type caCtx struct {
	Cert    *rpkiCert
	URI     string // 이 인증서 위치 (rsync)
	Base    string // 이 CA 의 객체를 읽을 기준 폴더 (그 아래 <host>/<path>)
	TA      string
	Depth   int
	IPs     ipResources // inherit 를 푼 실제 자원
	ASs     asResources
	Expires time.Time // 위 체인에서 가장 이른 만료
	NotBef  time.Time // 위 체인에서 가장 늦은 시작 (인증서 notBefore, manifest / CRL thisUpdate)
	Stale   time.Time // 위 체인의 manifest / CRL nextUpdate 중 가장 이른 것

	ccr  *ccrMft // 이 CA 의 manifest (CCR, ccr.go). processCA 가 채움, 아래 CA 의 SKI 를 processCert 가 더함
	memo string  // 객체 기억 열쇠 앞부분 (objmemo.go, "" = 기억 안 함)
}

// chainTimes : CA 하나 아래 객체에 물려주는 체인 시각 (jsonext 의 chainValidity / stale)
type chainTimes struct {
	NB, Exp, Stale time.Time
}

// vrpSource : VRP 하나가 나온 ROA (jsonext, AS / prefix 조회). 메모리 때문에 시각은 epoch 초
type vrpSource struct {
	URI     string
	TA      string
	NB, NA  int64 // ROA EE 유효기간
	ChainNB int64
	ChainNA int64
	Stale   int64
}

// unsafeRange : 거부된 CA 의 IP 자원 (A4 unsafe VRP 계산)
type unsafeRange struct {
	CA string
	V4 bool
	R  ipRange
}

type vrpKey struct {
	ASN       uint32
	Prefix    netip.Prefix
	MaxLength int
	TA        string
}

type aspaKey struct {
	Customer uint32
	TA       string
}

type aspaOut struct {
	Providers map[uint32]bool
	Expires   time.Time
}

type routerKeyOut struct {
	routerKey
	TA      string
	Expires time.Time
	URI     string
}

// objInfo : 전체 객체 목록 (E6) 한 줄
type objInfo struct {
	Type      string    `json:"type"`
	URI       string    `json:"uri"`
	SHA256    string    `json:"sha256,omitempty"`
	TA        string    `json:"ta"`
	Parent    string    `json:"parent,omitempty"` // 발행 CA 인증서 URI
	NotBefore time.Time `json:"notBefore,omitzero"`
	NotAfter  time.Time `json:"notAfter,omitzero"`
	Status    string    `json:"status"` // valid / rejected
	Reason    string    `json:"reason,omitempty"`
	Summary   any       `json:"summary,omitempty"`
}

// validator : 검증 한 번의 설정과 결과
type validator struct {
	CacheDir string
	Now      time.Time
	Workers  int
	Fetch    *fetcher // nil = 오프라인 (CacheDir 를 그대로 읽음, rpki-client 캐시 모양)
	KeepCAs  bool     // 검증된 CA 를 SKI 로 모음 (RSC 체인 확인, rsc.go). 메모리 때문에 평소에는 끔
	ValidDir string   // 직전 정상 publication point 저장 폴더 (valid.go). "" = 끔 (-validate 오프라인 비교)

	Constraints map[string]*taConstraints // TA 이름 -> constraints (constraints.go). nil = 끔 (기본)
	CCR         bool                      // rpki.ccr + json ccr_*_hash 를 씀 (ccr.go, 기본 끔)
	// PrevMftNames : 직전 회차의 CA (mftNameKey = 공개 키 + AKI) -> manifest URI (daemon 이 넘김, 읽기만). nil = 비교 안 함
	PrevMftNames map[[32]byte]string

	sem chan struct{}
	wg  sync.WaitGroup

	mu        sync.Mutex
	vrps      map[vrpKey]time.Time
	vrpSrc    map[vrpKey][]vrpSource
	unsafe    []unsafeRange
	aspas     map[aspaKey]*aspaOut
	rkeys     []routerKeyOut
	objects   []objInfo
	seenCA    map[string]bool        // caSeenKey (인증서 + 실제 자원) -> 이미 처리 (같은 인증서 두 번 / 순환 방지)
	validSeen map[string]bool        // 이번 회차에 본 직전 정상본 폴더 (나머지는 cleanValid 가 지움)
	mftNames  map[[32]byte]string    // 이번 회차의 CA -> manifest URI (다음 회차의 PrevMftNames)
	validLock map[string]*sync.Mutex // 직전 정상본 폴더마다 하나씩 (같은 폴더를 두 CA 가 동시에 쓰지 않게)
	count     map[string]int         // 통계 (종류별 valid / rejected, 경고)
	warnEx    map[string][]string    // 경고마다 예시 몇 개 (원인 확인용)
	failedTA  []string
	caBySKI   map[string][]*caRecord     // KeepCAs 일 때만
	ppShares  map[string]*ppShare        // ppShareKey -> 같은 publication point 를 가리킨 경로들 (ppshare.go)
	ppRes     map[string]*resSeen        // ppResKey -> 같은 publication point + 같은 자원으로 처리한 경로 (ppshare.go)
	keyPaths  map[string]int             // issuerKey -> 들어온 CA 경로 수 (objmemo.go)
	objMemo   map[string]*objCheck       // 같은 키의 경로가 둘 이상일 때 객체마다 경로와 무관한 결과 (objmemo.go)
	taRepos   map[string]map[string]bool // TA -> 이번 회차에 쓴 저장소 열쇠 (maxReposPerTA, repo_guard.go)

	ppBudget *byteBudget // 동시에 메모리에 올린 publication point 바이트 (maxPPInFlight)

	ccrMfts []*ccrMft // CCR (ccr.go) : 확인을 통과한 manifest
	ccrTAs  [][]byte  // CCR : 쓴 TA 인증서의 SKI
	ccrDER  []byte    // 이번 회차의 CCR (writeOutputs 가 만들고 daemon 이 보관한 뒤 비움)
}

// publication point 하나 (manifest + 나열된 파일) 의 바이트 상한과, 동시에 메모리에 올리는 합 (11-05 검토 12).
// 나열된 파일은 해시 확인 뒤 CA 처리가 끝날 때까지 메모리에 있음 -> CA 하나 상한만으로는 동시 처리 (Workers) 만큼 곱해짐.
// 2026-11 운영 최대 = ARIN 한 곳 109 MB (파일 48,934 개). 합이 차면 다음 CA 는 앞의 것이 끝날 때까지 기다림
const (
	maxPPBytes    = 512 << 20
	maxPPInFlight = 2 << 30
)

// byteBudget : 바이트 단위 세마포어 (acquire 는 남은 양이 될 때까지 기다림). n 은 전체보다 크면 안 됨
type byteBudget struct {
	mu   sync.Mutex
	cond *sync.Cond
	left int64
}

func newByteBudget(n int64) *byteBudget {
	b := &byteBudget{left: n}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *byteBudget) acquire(n int64) {
	b.mu.Lock()
	for b.left < n {
		b.cond.Wait()
	}
	b.left -= n
	b.mu.Unlock()
}

func (b *byteBudget) release(n int64) {
	b.mu.Lock()
	b.left += n
	b.mu.Unlock()
	b.cond.Broadcast()
}

func newValidator(cacheDir string, now time.Time, workers int) *validator {
	return &validator{
		CacheDir:  cacheDir,
		Now:       now,
		Workers:   workers,
		sem:       make(chan struct{}, workers),
		vrps:      map[vrpKey]time.Time{},
		vrpSrc:    map[vrpKey][]vrpSource{},
		aspas:     map[aspaKey]*aspaOut{},
		seenCA:    map[string]bool{},
		validSeen: map[string]bool{},
		mftNames:  map[[32]byte]string{},
		validLock: map[string]*sync.Mutex{},
		taRepos:   map[string]map[string]bool{},
		keyPaths:  map[string]int{},
		objMemo:   map[string]*objCheck{},
		ppBudget:  newByteBudget(maxPPInFlight),
		count:     map[string]int{},
		warnEx:    map[string][]string{},
	}
}

// run : TAL 마다 TA 를 읽고 트리 전체를 처리, 끝날 때까지 기다림
func (v *validator) run(tals []*tal) {
	for _, t := range tals {
		if v.Fetch != nil {
			if err := v.Fetch.fetchTA(t); err != nil {
				v.Fetch.logf("TA %s: fetch failed, using cached copy: %v", t.Name, err)
			}
		}
		ta, err := t.loadTA(v.CacheDir)
		if err == nil {
			err = v.checkValidity(ta.X509.NotBefore, ta.X509.NotAfter)
		}
		uri := t.rsyncURI()
		if err != nil {
			var res *resSummary
			if ta != nil { // 기간 밖 (파싱은 됨)
				res = newResSummary(ta.IPs, ta.ASs)
			}
			v.rejectCert(uri, t.Name, "", err, ta, nil, "TA", res)
			v.mu.Lock()
			v.failedTA = append(v.failedTA, t.Name)
			v.mu.Unlock()
			continue
		}
		v.warnSKI(ta, uri)
		v.mu.Lock()
		v.ccrTAs = append(v.ccrTAs, ta.SKI)
		v.mu.Unlock()
		v.valid("cer", uri, t.Name, "", ta.X509.Raw, ta.X509.NotBefore, ta.X509.NotAfter,
			certIDs(ta, map[string]any{"kind": "TA", "repository": ta.CARepository, "notify": ta.Notify, "resources": newResSummary(ta.IPs, ta.ASs)}))
		v.spawn(caCtx{Cert: ta, URI: uri, TA: t.Name, IPs: ta.IPs, ASs: ta.ASs,
			Expires: ta.X509.NotAfter, NotBef: ta.X509.NotBefore, Stale: ta.X509.NotAfter})
	}
	v.wg.Wait()
}

// spawn : CA 하나를 동시 처리 (동시 수는 sem 으로 Workers 개까지)
func (v *validator) spawn(ctx caCtx) {
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		// 저장소 수집은 검증 동시 수 (sem) 밖에서 (기다리는 동안 다른 CA 검증이 돌게)
		ctx.Base = v.CacheDir
		if v.Fetch != nil {
			if err := v.repoAllowed(&ctx); err != nil {
				v.reject("mft", ctx.Cert.Manifest, ctx.TA, ctx.URI, err)
				v.addUnsafe(ctx.URI, ctx.IPs)
				return
			}
			if ctx.Base = v.Fetch.ensure(ctx.Cert); ctx.Base == "" {
				// 받은 데이터가 전혀 없음 (rsync 끔 + RRDP 실패, 수집 중 panic). 빈 기준 = 현재 폴더 기준 상대 경로가 되므로 실패로
				v.reject("mft", ctx.Cert.Manifest, ctx.TA, ctx.URI, fmt.Errorf("no repository data"))
				v.addUnsafe(ctx.URI, ctx.IPs)
				return
			}
		}
		v.sem <- struct{}{}
		defer func() {
			if p := recover(); p != nil {
				v.reject("mft", ctx.Cert.Manifest, ctx.TA, ctx.URI, fmt.Errorf("panic: %v %s", p, debug.Stack()))
				v.addUnsafe(ctx.URI, ctx.IPs)
			}
			<-v.sem
		}()
		v.processCA(ctx)
	}()
}

// repoAllowed : 받기 전에 저장소 주소 확인 (11-05 검토 10)
//   - notify 정규화 (canonicalNotify). query / fragment 등이 있으면 notify 를 쓰지 않고 rsync 로 (경고)
//   - TA 하나 아래 서로 다른 저장소가 maxReposPerTA 를 넘으면 그 CA 실패
func (v *validator) repoAllowed(ctx *caCtx) error {
	c := ctx.Cert
	if c.Notify != "" {
		n, err := canonicalNotify(c.Notify)
		if err != nil {
			v.warn("rpkiNotify not usable, using rsync", c.Notify+": "+err.Error())
			n = ""
		}
		c.Notify = n // 직전 정상본 폴더 (validPPDir) 도 이 값으로
	}
	key := "rrdp " + c.Notify
	if c.Notify == "" {
		key = "rsync " + rsyncModule(c.CARepository)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	set := v.taRepos[ctx.TA]
	if set == nil {
		set = map[string]bool{}
		v.taRepos[ctx.TA] = set
	}
	if !set[key] {
		// 상한은 처음 보는 저장소에만 (12-15) : 전에는 먼저 온 순서라 한 CA 가 자식 CA 로 새 저장소를 상한만큼 내면
		// 뒤에 처리되는 정상 저장소가 거부됨 (VRP 가 빠짐). 받은 적 있는 저장소 (repo_guard.go knownRepo) 는 늘 받음
		if len(set) >= maxReposPerTA && (v.Fetch == nil || !v.Fetch.knownRepo(key)) {
			return fmt.Errorf("too many repositories under TA %s (max %d new)", ctx.TA, maxReposPerTA)
		}
		set[key] = true
	}
	return nil
}

// ---- 기록 도우미 ----

func (v *validator) inc(key string) {
	v.mu.Lock()
	v.count[key]++
	v.mu.Unlock()
}

// warn : 경고 개수 + 앞의 5 개는 예시 (detail) 로 남김 (summary.txt)
func (v *validator) warn(what, detail string) {
	v.mu.Lock()
	v.count["warn: "+what]++
	if ex := v.warnEx[what]; len(ex) < 5 && !slices.Contains(ex, detail) {
		v.warnEx[what] = append(ex, detail)
	}
	v.mu.Unlock()
}

// warnStrict : 이름 형식 위반 (-strict 를 켜면 거부될 인증서, 인증서마다 1 번). 개수는 history 의 strict_violations
const warnStrict = "strict violation"

// warnSKI : 확인을 통과한 인증서의 SKI 가 키 해시가 아니면 경고 (거부는 보류, 11-02 사용자 : 적용하고 지켜봄).
// 프로파일과 다른 점 (c.Warns, cert.go) 도 같이 경고 : 거부는 아직 안 함, 개수를 보고 정함
func (v *validator) warnSKI(c *rpkiCert, uri string) {
	if c.SKIBad {
		v.warn("SKI is not SHA-1 of public key", uri)
	}
	if c.NameViol {
		v.warn(warnStrict, uri)
	}
	for _, w := range c.Warns {
		v.warn("profile: "+w, uri)
	}
}

func (v *validator) reject(typ, uri, ta, parent string, err error) {
	v.rejectSum(typ, uri, ta, parent, err, nil)
}

// certIDs : 정상 인증서 summary 에 식별 정보를 더함 (11-20 장승 요청, 인증서 경로 화면에서 CA 키를 보여 주려고)
//
//	ski / aki = 대문자 hex (aki 는 TA 면 없을 수 있음 -> 뺌), serial = 대문자 hex, spki_sha256 = 공개 키 (SPKI DER) sha256 소문자 hex
func certIDs(c *rpkiCert, m map[string]any) map[string]any {
	m["ski"] = fmt.Sprintf("%X", c.SKI)
	if len(c.AKI) > 0 {
		m["aki"] = fmt.Sprintf("%X", c.AKI)
	}
	m["serial"] = fmt.Sprintf("%X", c.X509.SerialNumber)
	m["spki_sha256"] = fmt.Sprintf("%x", sha256.Sum256(c.X509.RawSubjectPublicKeyInfo))
	return m
}

// rejectCert : 거부된 인증서. 종류 (TA / CA / router) 를 알면 summary.kind 로 남김 (objects 의 kind 조건)
// 파싱부터 실패하면 c = nil -> 종류 모름 (summary 없음). raw = 파일 (nil = 없음)
// 파싱이 됐으면 유효 기간 / sha256 / 정상 인증서와 같은 summary 도 (11-21 장승 요청). res = 푼 자원 (CA, 못 풀었으면 nil)
func (v *validator) rejectCert(uri, ta, parent string, err error, c *rpkiCert, raw []byte, kind string, res *resSummary) {
	if c == nil {
		var sum any
		if kind != "" {
			sum = map[string]any{"kind": kind}
		}
		v.rejectFull("cer", uri, ta, parent, err, raw, time.Time{}, time.Time{}, sum)
		return
	}
	if raw == nil {
		raw = c.X509.Raw
	}
	v.rejectFull("cer", uri, ta, parent, err, raw, c.X509.NotBefore, c.X509.NotAfter, certSummary(c, kind, res))
}

// certSummary : 거부된 인증서의 summary. 정상일 때 (processCert) 와 같은 칸에서 아는 것만
func certSummary(c *rpkiCert, kind string, res *resSummary) map[string]any {
	if kind == "" {
		kind = c.Kind.String()
	}
	m := map[string]any{"kind": kind}
	switch c.Kind {
	case kindCA:
		m["repository"], m["notify"] = c.CARepository, c.Notify
		if res != nil {
			m["resources"] = res
		}
	case kindRouter:
		if keys, err := c.routerKeys(); err == nil {
			var asns []uint32
			for _, k := range keys {
				asns = append(asns, k.ASN)
			}
			m["asns"] = asns
		}
	}
	return certIDs(c, m)
}

func (v *validator) rejectSum(typ, uri, ta, parent string, err error, sum any) {
	v.rejectFull(typ, uri, ta, parent, err, nil, time.Time{}, time.Time{}, sum)
}

// rejectFull : 거부 한 줄. raw / nb / na 가 있으면 sha256 / notBefore / notAfter 도 (0 = 칸 없음)
func (v *validator) rejectFull(typ, uri, ta, parent string, err error, raw []byte, nb, na time.Time, sum any) {
	h := objHash(raw) // 잠금 밖에서 (모든 경로가 기다리지 않게)
	v.mu.Lock()
	v.count[typ+" rejected"]++
	v.objects = append(v.objects, objInfo{Type: typ, URI: uri, SHA256: h, TA: ta, Parent: parent,
		NotBefore: nb, NotAfter: na, Status: "rejected", Reason: publicMsg(err.Error(), v.CacheDir), Summary: sum})
	v.mu.Unlock()
}

// objHash : 파일 sha256 소문자 hex (nil = "")
func objHash(raw []byte) string {
	if raw == nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (v *validator) valid(typ, uri, ta, parent string, raw []byte, nb, na time.Time, summary any) {
	h := objHash(raw)
	v.mu.Lock()
	v.count[typ+" valid"]++
	v.objects = append(v.objects, objInfo{Type: typ, URI: uri, SHA256: h, TA: ta, Parent: parent,
		NotBefore: nb, NotAfter: na, Status: "valid", Summary: summary})
	v.mu.Unlock()
}

// ---- 공통 검사 ----

func (v *validator) checkValidity(nb, na time.Time) error {
	if v.Now.Before(nb) {
		return fmt.Errorf("certificate is not yet valid")
	}
	if v.Now.After(na) {
		return fmt.Errorf("certificate has expired")
	}
	return nil
}

// uriPath : rsync URI -> base 아래 파일 경로 (validURI 가 .. 을 이미 막음)
func uriPath(base, uri string) (string, error) {
	if !validURI(uri, "rsync://") {
		return "", fmt.Errorf("bad URI %q", uri)
	}
	return filepath.Join(base, filepath.FromSlash(strings.TrimPrefix(uri, "rsync://"))), nil
}

// checkIssued : 인증서 c 가 CA ca 가 낸 것이 맞는지 (서명, AKI, 폐기, 유효기간, CRLDP)
func (v *validator) checkIssued(ctx *caCtx, crl *rpkiCRL, crlURI string, c *rpkiCert) error {
	if !bytes.Equal(c.AKI, ctx.Cert.SKI) {
		return fmt.Errorf("AKI does not match issuer SKI")
	}
	if err := c.X509.CheckSignatureFrom(ctx.Cert.X509); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if crl != nil && crl.Revoked[c.X509.SerialNumber.String()] {
		return fmt.Errorf("certificate is revoked")
	}
	if err := v.checkValidity(c.X509.NotBefore, c.X509.NotAfter); err != nil {
		return err
	}
	if c.CRLDP != crlURI {
		return fmt.Errorf("CRLDP %s does not match issuer CRL %s", c.CRLDP, crlURI)
	}
	if c.CAIssuers != ctx.URI {
		v.warn("AIA does not match issuer location", "aia "+c.CAIssuers+" issuer "+ctx.URI)
	}
	return nil
}

// resolveResources : inherit 를 부모 자원으로 바꾸고, 부모 자원 안에 있는지 확인
func resolveResources(c *rpkiCert, parent *caCtx) (ipResources, asResources, error) {
	var ips ipResources
	fams := []struct {
		child, par ipFamily
		out        *ipFamily
		name       string
	}{
		{c.IPs.V4, parent.IPs.V4, &ips.V4, "IPv4"},
		{c.IPs.V6, parent.IPs.V6, &ips.V6, "IPv6"},
	}
	for _, f := range fams {
		switch {
		case !f.child.Present:
		case f.child.Inherit:
			// 부모에 없는 체계를 inherit = 빈 자원 (rpki-client 와 같음, GBR EE 에 실제로 있음)
			*f.out = f.par
		default:
			for _, r := range f.child.Ranges {
				if !f.par.Present || !ipCovered(f.par.Ranges, r) {
					return ips, asResources{}, fmt.Errorf("%s resources not covered by issuer", f.name)
				}
			}
			*f.out = f.child
		}
	}
	var as asResources
	switch {
	case !c.ASs.Present:
	case c.ASs.Inherit:
		as = parent.ASs // 부모에 없으면 빈 자원
	default:
		for _, r := range c.ASs.Ranges {
			if !parent.ASs.Present || !asCovered(parent.ASs.Ranges, r) {
				return ips, as, fmt.Errorf("AS resources not covered by issuer")
			}
		}
		as = c.ASs
	}
	return ips, as, nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// addUnsafe : 거부된 CA 의 IP 자원을 기록 (그 자원과 겹치는 다른 VRP = unsafe, A4)
func (v *validator) addUnsafe(caURI string, ips ipResources) {
	v.mu.Lock()
	for _, r := range ips.V4.Ranges {
		v.unsafe = append(v.unsafe, unsafeRange{caURI, true, r})
	}
	for _, r := range ips.V6.Ranges {
		v.unsafe = append(v.unsafe, unsafeRange{caURI, false, r})
	}
	v.mu.Unlock()
}

// ownIPs : 거부된 인증서의 IP 자원 (inherit 는 부모 것으로)
func ownIPs(c *rpkiCert, parent *caCtx) ipResources {
	ips := c.IPs
	if ips.V4.Inherit {
		ips.V4 = parent.IPs.V4
	}
	if ips.V6.Inherit {
		ips.V6 = parent.IPs.V6
	}
	return ips
}

// ---- CA 하나 ----

// mftEntry : manifest 에 나열되고 해시가 맞은 파일
type mftEntry struct {
	Name string
	URI  string
	Data []byte
	Hash [32]byte // manifest 의 sha256 (Data 와 맞는 것을 확인함)
}

func (v *validator) processCA(ctx caCtx) {
	c := ctx.Cert
	if ctx.Depth > maxCADepth {
		v.reject("mft", c.Manifest, ctx.TA, ctx.URI, fmt.Errorf("CA depth over %d", maxCADepth))
		v.addUnsafe(ctx.URI, ctx.IPs)
		return
	}
	// 같은 CA 판정은 인증서 자체 + 실제 자원으로 : manifest URI 로 하면 아무 CA 가 남의 manifest URI 를 쓴 자식 CA 를 먼저 내세워
	// 진짜 CA 를 "duplicate" 로 빠뜨릴 수 있음 (11-05 검토 3). 자원을 빼면 inherit 하는 자식 CA 가 가짜 경로 (같은 키 / SIA,
	// 공격자 자원) 로 먼저 처리될 때 진짜 경로의 같은 인증서가 빠짐 (11-23, confirming_ca_test.go).
	// 순환은 같은 인증서가 같은 자원으로 다시 나오는 것으로 끊김 (순환 안의 자원은 늘지 않음, + 깊이 상한)
	sum := caSeenKey(c, ctx.IPs, ctx.ASs)
	v.mu.Lock()
	dup := v.seenCA[string(sum[:])]
	v.seenCA[string(sum[:])] = true
	v.mu.Unlock()
	if dup {
		v.warn("duplicate CA (same certificate and resources)", ctx.URI)
		return
	}
	if v.sameResources(&ctx) {
		v.warn("publication point already processed with the same resources, skipped", ctx.URI)
		return
	}
	v.notePath(c)

	// 같은 publication point 를 가리키는 다른 CA 인증서가 이미 둘 이상이면 2 번째가 만든 색인으로 (ppshare.go)
	sh, n := v.sharePP(&ctx)
	if n >= 3 {
		v.waitShared(sh)
		if sh.idx != nil || sh.err != nil {
			v.processShared(ctx, sh)
			return
		}
	}
	var ix *ppIndex
	if n == 2 {
		defer func() { // panic 이어도 닫음 (기다리는 경로는 색인 없이 전부 처리)
			sh.idx = ix
			close(sh.ready)
		}()
	}

	pp, fallback, err := v.publicationPoint(&ctx)
	if err != nil {
		if n == 2 {
			sh.err = err
		}
		v.reject("mft", c.Manifest, ctx.TA, ctx.URI, fmt.Errorf("no valid manifest available: %w", err))
		v.addUnsafe(ctx.URI, ctx.IPs)
		return
	}
	defer pp.done() // 나열된 파일을 다 쓴 뒤 바이트 예산을 돌려줌
	v.caStart(&ctx, pp.mft, pp.mftDER, pp.crl, pp.crlURI, fallback)
	ch := v.chainOf(&ctx, pp.mft, pp.crl)

	var building *ppIndex
	if n == 2 {
		building = newPPIndex(pp, fallback)
	}
	ctx.memo = v.memoPrefix(c, pp.crl, pp.crlURI)
	var ms memoStat
	for i, f := range pp.files {
		var note *ppFile
		if building != nil {
			note = &building.files[i]
		}
		ext := strings.TrimPrefix(filepath.Ext(f.Name), ".")
		ms.add(v.processFile(&ctx, pp.crl, pp.crlURI, f, ext, ch, note))
	}
	v.memoWarn(&ctx, ms, len(pp.files))
	ix = building // 끝까지 처리했을 때만 색인을 내놓음
}

// caStart : publication point 를 확인한 CA 의 기록 (CCR, RSC 용 CA 목록, manifest / CRL 객체)
func (v *validator) caStart(ctx *caCtx, mft *rpkiManifest, mftDER []byte, crl *rpkiCRL, crlURI string, fallback bool) {
	c := ctx.Cert
	ctx.ccr = newCCRMft(mftDER, mft)
	v.mu.Lock()
	v.ccrMfts = append(v.ccrMfts, ctx.ccr)
	if v.KeepCAs {
		if v.caBySKI == nil {
			v.caBySKI = map[string][]*caRecord{}
		}
		v.caBySKI[string(c.SKI)] = append(v.caBySKI[string(c.SKI)], &caRecord{*ctx, crl, crlURI})
	}
	v.mu.Unlock()
	mftSum := map[string]any{"number": mft.Number.String(), "files": len(mft.Files)}
	if fallback {
		mftSum["fallback"] = true // 새것이 틀려 직전 정상본으로 검증
	}
	v.valid("mft", c.Manifest, ctx.TA, ctx.URI, mftDER, mft.ThisUpdate, mft.NextUpdate, mftSum)
	v.valid("crl", crlURI, ctx.TA, ctx.URI, crl.X509.Raw, crl.ThisUpdate, crl.NextUpdate,
		map[string]any{"revoked": len(crl.Revoked)})
}

// chainOf : 이 CA 아래 객체의 체인 시각 (만료 = 체인, manifest, CRL 중 가장 이른 것)
func (v *validator) chainOf(ctx *caCtx, mft *rpkiManifest, crl *rpkiCRL) chainTimes {
	return chainTimes{
		NB:    maxTime(maxTime(ctx.NotBef, mft.ThisUpdate), crl.ThisUpdate),
		Exp:   minTime(minTime(ctx.Expires, mft.NextUpdate), crl.NextUpdate),
		Stale: minTime(minTime(ctx.Stale, mft.NextUpdate), crl.NextUpdate),
	}
}

// processFile : 나열된 파일 하나 (종류별로). note = 색인을 만드는 중이면 그 파일 칸 (ppshare.go), 아니면 nil.
// 돌려주는 값 = 같은 키의 다른 경로에서 본 객체였는지 (objmemo.go, 부른 쪽이 CA 마다 한 줄로 묶음)
func (v *validator) processFile(ctx *caCtx, crl *rpkiCRL, crlURI string, f mftEntry, ext string, ch chainTimes, note *ppFile) (seen memoSeen) {
	v.safeFile(ctx, f, ext, func() {
		switch ext {
		case "crl":
			// processCA 가 처리
		case "cer", "roa", "asa", "spl", "gbr", "tak":
			seen = v.processObject(ctx, crl, crlURI, f, ext, ch, note)
		default:
			v.inc("unknown file type " + ext)
		}
	})
	return seen
}

// processObject : 인증서 / 서명 객체 하나. 기억이 켜진 경로 (ctx.memo) 면 같은 키의 다른 경로가 본 결과를 다시 씀
func (v *validator) processObject(ctx *caCtx, crl *rpkiCRL, crlURI string, f mftEntry, ext string, ch chainTimes, note *ppFile) memoSeen {
	var mk string
	var m *objCheck
	fresh, index := false, note
	seen := memoNew
	if ctx.memo != "" {
		mk, m = v.memoFor(ctx, f, ext)
		if m != nil {
			note.copyNote(&m.file)
			if !m.file.relevant(ctx) {
				return memoSkipped
			}
			seen = memoRepeat
		} else {
			// 처음 보는 객체 : 처리하면서 결과를 적음 (경로와 무관한 검사를 통과하면 noteCert / noteSigned 가 skip 을 풂)
			m, fresh = &objCheck{file: ppFile{skip: true}}, true
			note = &m.file
		}
	}
	if ext == "cer" {
		v.processCert(ctx, crl, crlURI, f, ch, note, m)
	} else {
		v.processSigned(ctx, crl, crlURI, f, ext, ch, note, m, seen == memoRepeat)
	}
	if fresh { // panic 이면 여기 오지 않음 = 적지 않음 (다음 경로가 다시 처리)
		index.copyNote(&m.file)
		v.memoPut(mk, m)
	}
	return seen
}

// caSeenKey : seenCA 열쇠 = sha256(인증서 DER, 0, inherit 를 푼 IPv4 / IPv6 / AS 자원)
func caSeenKey(c *rpkiCert, ips ipResources, as asResources) [32]byte {
	h := sha256.New()
	h.Write(c.X509.Raw)
	h.Write([]byte{0})
	writeResources(h, ips, as)
	var k [32]byte
	h.Sum(k[:0])
	return k
}

// writeResources : 실제 자원 (IPv4 / IPv6 / AS) 을 해시에 (caSeenKey, ppResKey)
func writeResources(h hash.Hash, ips ipResources, as asResources) {
	for _, f := range []ipFamily{ips.V4, ips.V6} {
		h.Write([]byte{'f', b2i(f.Present)})
		for _, r := range f.Ranges {
			h.Write(r.Min[:])
			h.Write(r.Max[:])
		}
	}
	h.Write([]byte{'a', b2i(as.Present)})
	for _, r := range as.Ranges {
		h.Write(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, r.Min), r.Max))
	}
}

func b2i(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// safeFile : 나열된 파일 하나를 처리. panic 이면 그 파일만 거부하고 다음 파일로 (11-05 검토 13).
// 전에는 CA 전체를 거부로 적으면서도 그 전에 넣은 VRP / 띄운 자식 CA 는 그대로 나가 기록과 출력이 어긋났음.
// 결과를 넣는 곳은 v.mu 를 defer 로 풀어야 함 (panic 때 잠금이 남으면 아래 reject 가 멈춤)
func (v *validator) safeFile(ctx *caCtx, f mftEntry, ext string, fn func()) {
	defer func() {
		if p := recover(); p != nil {
			v.reject(ext, f.URI, ctx.TA, ctx.URI, fmt.Errorf("panic: %v %s", p, debug.Stack()))
		}
	}()
	fn()
}

// publicationPoint : 받은 캐시의 publication point. 틀리면 직전 정상본 (ValidDir, valid.go) 으로 다시. fallback = 직전 정상본을 씀
func (v *validator) publicationPoint(ctx *caCtx) (*pubPoint, bool, error) {
	c := ctx.Cert
	pp, err := v.loadPublicationPoint(ctx, func(uri string) (string, error) { return uriPath(ctx.Base, uri) }, v.ppBudget)
	if v.ValidDir == "" {
		return pp, false, err
	}
	v.noteMftName(c)
	dir := validPPDir(v.ValidDir, c)
	return v.withValid(dir, c.Manifest, pp, err, func() (*pubPoint, error) { return v.loadPublicationPoint(ctx, validAt(dir), nil) })
}

// noteMftName : CA 마다 manifest URI 를 적고, 직전 회차와 파일 이름 (URI 마지막 칸) 이 다르면 경고.
// RFC 9981 2 : 이름이 바뀌면 manifest 번호를 처음부터 셈 (저장본 폴더가 manifest URI 마다 따로라 저절로 됨) + 운영자에게 알림.
// 재시작 / 판 올리기 뒤 첫 회차는 직전 표가 없어 비교하지 않음.
// CA 구분 = 공개 키 + AKI (발급자) : 공개 키만이면 남의 키를 넣은 다른 발급자의 인증서 (confirming_ca_test.go) 가
// 다른 manifest 이름을 가리킬 때 같은 CA 로 섞여 회차마다 거짓 경고가 남
func (v *validator) noteMftName(c *rpkiCert) {
	k := mftNameKey(c)
	v.mu.Lock()
	v.mftNames[k] = c.Manifest
	v.mu.Unlock()
	if old, ok := v.PrevMftNames[k]; ok && path.Base(old) != path.Base(c.Manifest) {
		v.warn("manifest filename changed, manifest number reset (RFC 9981)", old+" -> "+c.Manifest)
	}
}

// mftNameKey : noteMftName 의 CA 열쇠 = sha256(SubjectPublicKeyInfo, 0, AKI)
func mftNameKey(c *rpkiCert) [32]byte {
	h := sha256.New()
	h.Write(c.X509.RawSubjectPublicKeyInfo)
	h.Write([]byte{0})
	h.Write(c.AKI)
	var k [32]byte
	h.Sum(k[:0])
	return k
}

// withValid : 새로 받은 것 (pp, err) 과 저장본 (dir, loadOld 로 다시 검증) 중 쓸 것을 고르고, 새것이 맞으면 저장
//   - 저장본 없음 : 새것 그대로 (맞으면 저장)
//   - 새것이 맞고 번호가 같거나 큼 : 새것 (저장)
//   - 새것이 틀림, 또는 번호가 작아짐 : 저장본이 지금도 유효하면 저장본 (fallback)
//   - 번호가 작아졌는데 저장본이 이미 유효하지 않음 : 되돌릴 대상이 없으니 새것을 받음 (CA 를 다시 만듦 등, 11-05 검토 4)
func (v *validator) withValid(dir, mftURI string, pp *pubPoint, err error, loadOld func() (*pubPoint, error)) (*pubPoint, bool, error) {
	v.mu.Lock()
	v.validSeen[dir] = true
	lk := v.validLock[dir]
	if lk == nil {
		lk = &sync.Mutex{}
		v.validLock[dir] = lk
	}
	v.mu.Unlock()
	lk.Lock()
	defer lk.Unlock()

	store := func() {
		if serr := storeValid(dir, path.Base(mftURI), pp); serr != nil {
			v.warn("cannot store valid publication point", mftURI+": "+serr.Error())
		}
	}
	prev := storedNumber(dir)
	if prev == nil {
		if err == nil {
			store()
		}
		return pp, false, err
	}
	back := ""
	if err == nil {
		back = mftWentBack(pp.mft, prev, storedThisUpdate(dir))
	}
	if err == nil && back == "" {
		store()
		return pp, false, nil
	}
	old, oerr := loadOld()
	if back != "" {
		if oerr != nil {
			v.warn("manifest went back, previous copy no longer valid: accepted", mftURI+": "+back)
			store()
			return pp, false, nil
		}
		err = errors.New(back)
	}
	if oerr != nil {
		return nil, false, fmt.Errorf("%w (previous valid copy: %v)", err, oerr)
	}
	v.warn("manifest failed, using previous valid publication point", mftURI+": "+err.Error())
	pp.done() // 번호가 작아진 새것 (틀린 새것은 이미 nil)
	return old, true, nil
}

// pubPoint : 확인을 마친 publication point (manifest + CRL + 나열된 파일)
type pubPoint struct {
	mft    *rpkiManifest
	mftDER []byte
	crl    *rpkiCRL
	crlURI string
	files  []mftEntry
	paths  map[string]string // 파일 이름 -> 읽은 곳 (직전 정상본 저장 때 hard link 원본)

	budget *byteBudget // 잡은 바이트를 돌려줄 곳 (nil = 안 잡음)
	held   int64
}

// done : 나열된 파일을 다 쓴 뒤 잡은 바이트를 돌려줌 (여러 번 불러도 한 번만, nil 이어도 됨)
func (pp *pubPoint) done() {
	if pp != nil && pp.budget != nil {
		pp.budget.release(pp.held)
		pp.budget, pp.held = nil, 0
	}
}

// loadPublicationPoint : manifest + CRL + 나열된 파일 전부 (하나라도 틀리면 오류 = CA 전체 버림)
// at : 객체 URI -> 읽을 파일 (받은 캐시 = uriPath(ctx.Base, uri), 직전 정상본 = 그 폴더의 파일 이름)
// budget : 나열된 파일을 읽기 전에 그 크기만큼 잡음 (nil = 안 잡음 : 직전 정상본으로 다시 읽을 때, 드문 길이라 기다리다 서로 막히지 않게)
func (v *validator) loadPublicationPoint(ctx *caCtx, at func(uri string) (string, error), budget *byteBudget) (_ *pubPoint, err error) {
	c := ctx.Cert
	paths := map[string]string{}
	mp, err := at(c.Manifest)
	if err != nil {
		return nil, err
	}
	paths[path.Base(c.Manifest)] = mp
	der, err := readObject(mp)
	if err != nil {
		return nil, err
	}
	mft, err := parseManifest(der)
	if err != nil {
		return nil, err
	}
	ee := mft.EE
	if !bytes.Equal(ee.AKI, c.SKI) {
		return nil, fmt.Errorf("manifest EE AKI does not match CA SKI")
	}
	if err := ee.X509.CheckSignatureFrom(c.X509); err != nil {
		return nil, fmt.Errorf("manifest EE signature: %w", err)
	}
	if err := v.checkValidity(ee.X509.NotBefore, ee.X509.NotAfter); err != nil {
		return nil, fmt.Errorf("manifest EE: %w", err)
	}
	if v.Now.Before(mft.ThisUpdate) {
		return nil, fmt.Errorf("manifest thisUpdate in the future")
	}
	if v.Now.After(mft.NextUpdate) {
		return nil, fmt.Errorf("manifest is stale (nextUpdate %s)", mft.NextUpdate.Format(time.RFC3339))
	}
	// RFC 9981 4 : manifest 의 signedObject 가 받은 위치 (CA 의 rpkiManifest = 캐시에서 읽은 곳) 와 다르면
	// 수집 실패로 봄 -> withValid 가 직전 정상본 (RFC 9286 6.6). 다른 곳의 manifest 를 옮겨 놓은 재생 공격 방지
	if ee.SignedObject != c.Manifest {
		return nil, fmt.Errorf("manifest EE signedObject %s does not match location", ee.SignedObject)
	}
	v.warnSKI(ee, c.Manifest)

	// 나열된 파일 : 같은 폴더 (manifest 위치 기준), 해시 확인.
	// 먼저 크기만 더해 상한 확인 + 그만큼 잡음 (maxPPBytes / maxPPInFlight). 읽은 양이 잰 것보다 크면 (그 사이 바뀜) 오류
	base := c.Manifest[:strings.LastIndexByte(c.Manifest, '/')+1]
	total := int64(len(der))
	for _, mf := range mft.Files {
		p, err := at(base + mf.Name)
		if err != nil {
			return nil, err
		}
		paths[mf.Name] = p
		st, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("listed file %s: %w", mf.Name, err)
		}
		if total += st.Size(); total > maxPPBytes {
			return nil, fmt.Errorf("publication point larger than %d MB", maxPPBytes>>20)
		}
	}
	pp := &pubPoint{mft: mft, mftDER: der, paths: paths}
	if budget != nil {
		budget.acquire(total)
		pp.budget, pp.held = budget, total
		defer func() {
			if err != nil {
				pp.done()
			}
		}()
	}
	read := int64(len(der))
	var files []mftEntry
	var crlEntry *mftEntry
	for _, mf := range mft.Files {
		uri := base + mf.Name
		data, err := readObject(paths[mf.Name])
		if err != nil {
			return nil, fmt.Errorf("listed file %s: %w", mf.Name, err)
		}
		if read += int64(len(data)); read > total {
			return nil, fmt.Errorf("listed file %s: changed while reading", mf.Name)
		}
		if sha256.Sum256(data) != mf.Hash {
			return nil, fmt.Errorf("listed file %s: hash mismatch", mf.Name)
		}
		files = append(files, mftEntry{mf.Name, uri, data, mf.Hash})
		if strings.HasSuffix(mf.Name, ".crl") {
			if crlEntry != nil {
				return nil, fmt.Errorf("more than one CRL")
			}
			crlEntry = &files[len(files)-1]
		}
	}
	if crlEntry == nil {
		return nil, fmt.Errorf("no CRL in manifest")
	}
	crlURI := crlEntry.URI
	crl, err := parseCRL(crlEntry.Data)
	if err != nil {
		return nil, fmt.Errorf("CRL: %w", err)
	}
	if !bytes.Equal(crl.AKI, c.SKI) {
		return nil, fmt.Errorf("CRL AKI does not match CA SKI")
	}
	if err := crl.X509.CheckSignatureFrom(c.X509); err != nil {
		return nil, fmt.Errorf("CRL signature: %w", err)
	}
	if v.Now.Before(crl.ThisUpdate) {
		return nil, fmt.Errorf("CRL thisUpdate in the future")
	}
	if v.Now.After(crl.NextUpdate) {
		return nil, fmt.Errorf("CRL has expired")
	}
	if crl.Revoked[ee.X509.SerialNumber.String()] {
		return nil, fmt.Errorf("manifest EE is revoked")
	}
	pp.crl, pp.crlURI, pp.files = crl, crlURI, files
	// manifest EE 의 CRLDP 가 이 CA 의 CRL 이 아니면 경고 (RFC 6487 4.8.6, 다른 객체의 EE 는 checkIssued 가 거부. 정할 때까지 경고만)
	if ee.CRLDP != crlURI {
		v.warn("manifest EE CRLDP does not match issuer CRL", c.Manifest+": "+ee.CRLDP)
	}
	return pp, nil
}

// readObject : 크기 상한을 지키며 파일 읽기
func readObject(p string) ([]byte, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxObjectSize {
		return nil, fmt.Errorf("not a regular file or too large")
	}
	return os.ReadFile(p)
}

// ---- 자식 인증서 (.cer) ----

// processCert : m = 객체 기억 (objmemo.go, nil = 안 함). 기억에 결과가 있으면 파싱 / 발급 확인을 건너뜀
func (v *validator) processCert(ctx *caCtx, crl *rpkiCRL, crlURI string, f mftEntry, ch chainTimes, note *ppFile, m *objCheck) {
	var cc *certCheck
	if m != nil {
		cc = m.cert
	}
	if cc == nil {
		cc = &certCheck{}
		if cc.c, cc.err = parseCert(f.Data, false); cc.err == nil {
			cc.err = v.checkIssued(ctx, crl, crlURI, cc.c)
		}
		if m != nil {
			m.cert = cc
		}
	}
	c, err := cc.c, cc.err
	if err == nil {
		note.noteCert(c) // 여기까지가 경로와 무관한 검사
	}
	var ips ipResources
	var as asResources
	var res *resSummary // 자원을 풀었으면 거부 summary 에도
	if err == nil {
		if ips, as, err = resolveResources(c, ctx); err == nil {
			res = newResSummary(ips, as)
		}
	}
	if err != nil {
		v.rejectCert(f.URI, ctx.TA, ctx.URI, err, c, f.Data, "", res)
		if c != nil && c.Kind == kindCA {
			v.addUnsafe(f.URI, ownIPs(c, ctx))
		}
		return
	}
	v.warnSKI(c, f.URI)
	exp := minTime(ch.Exp, c.X509.NotAfter)

	switch c.Kind {
	case kindCA:
		if c.SelfSigned {
			v.rejectCert(f.URI, ctx.TA, ctx.URI, fmt.Errorf("self-signed certificate below TA"), c, f.Data, "", res)
			return
		}
		if ctx.ccr != nil {
			v.mu.Lock()
			ctx.ccr.Subs = append(ctx.ccr.Subs, c.SKI)
			v.mu.Unlock()
		}
		v.valid("cer", f.URI, ctx.TA, ctx.URI, f.Data, c.X509.NotBefore, c.X509.NotAfter,
			certIDs(c, map[string]any{"kind": "CA", "repository": c.CARepository, "notify": c.Notify, "resources": res}))
		v.spawn(caCtx{Cert: c, URI: f.URI, TA: ctx.TA, Depth: ctx.Depth + 1, IPs: ips, ASs: as,
			Expires: exp, NotBef: maxTime(ch.NB, c.X509.NotBefore), Stale: ch.Stale})
	case kindRouter:
		keys, err := c.routerKeys()
		if err == nil {
			err = v.Constraints[ctx.TA].check(c)
		}
		if err != nil {
			v.rejectCert(f.URI, ctx.TA, ctx.URI, err, c, f.Data, "", nil)
			return
		}
		var asns []uint32
		v.mu.Lock()
		for _, k := range keys {
			v.rkeys = append(v.rkeys, routerKeyOut{k, ctx.TA, exp, f.URI})
			asns = append(asns, k.ASN)
		}
		v.mu.Unlock()
		v.valid("cer", f.URI, ctx.TA, ctx.URI, f.Data, c.X509.NotBefore, c.X509.NotAfter,
			certIDs(c, map[string]any{"kind": "router", "asns": asns}))
	}
}

// ---- 서명 객체 ----

// checkSigned : 서명 객체의 경로와 무관한 검사 (종류별 파싱 + EE 가 이 CA 가 낸 것인지)
func (v *validator) checkSigned(ctx *caCtx, crl *rpkiCRL, crlURI string, data []byte, ext string) *signedCheck {
	sc := &signedCheck{}
	var err error
	switch ext {
	case "roa":
		if sc.roa, err = parseROA(data); err == nil {
			sc.so = sc.roa.signedObject
		}
	case "asa":
		if sc.aspa, err = parseASPA(data); err == nil {
			sc.so = sc.aspa.signedObject
			sc.summary = map[string]any{"customer": sc.aspa.Customer, "providers": sc.aspa.Providers}
		}
	case "spl":
		var s *rpkiSPL
		if s, err = parseSPL(data); err == nil {
			sc.so = s.signedObject
			sc.summary = map[string]any{"asn": s.ASN, "prefixes": s.Prefixes}
		}
	case "gbr":
		var g *rpkiGBR
		if g, err = parseGBR(data); err == nil {
			sc.so = g.signedObject
			sc.summary = map[string]any{"vcard": g.Props, "warnings": g.Warn}
		}
	case "tak":
		if sc.tak, err = parseTAK(data); err == nil {
			sc.so = sc.tak.signedObject
			t := map[string]any{"current": fmt.Sprintf("%X", sc.tak.Current.SKI)}
			if sc.tak.Predecessor != nil {
				t["predecessor"] = fmt.Sprintf("%X", sc.tak.Predecessor.SKI)
			}
			if sc.tak.Successor != nil {
				t["successor"] = fmt.Sprintf("%X", sc.tak.Successor.SKI)
			}
			sc.summary = t
		}
	}
	if err == nil {
		err = v.checkIssued(ctx, crl, crlURI, sc.so.EE)
	}
	sc.err = err
	return sc
}

// processSigned : m = 객체 기억 (objmemo.go, nil = 안 함). 기억에 결과가 있으면 파싱 / EE 발급 확인을 건너뜀.
// repeat = 같은 키의 다른 경로가 이미 정상으로 처리한 객체 : VRP / ASPA 는 이 경로로도 넣고 객체 기록 (objects) 은 남기지 않음
func (v *validator) processSigned(ctx *caCtx, crl *rpkiCRL, crlURI string, f mftEntry, ext string, ch chainTimes, note *ppFile, m *objCheck, repeat bool) {
	var sc *signedCheck
	if m != nil {
		sc = m.sig
	}
	if sc == nil {
		sc = v.checkSigned(ctx, crl, crlURI, f.Data, ext)
		if m != nil {
			m.sig = sc
		}
	}
	so, roa, aspa, tak, summary, err := sc.so, sc.roa, sc.aspa, sc.tak, sc.summary, sc.err

	var ips ipResources
	if err == nil {
		note.noteSigned(so.EE, roa) // 여기까지가 경로와 무관한 검사
		ips, _, err = resolveResources(so.EE, ctx)
	}
	if err == nil && roa != nil {
		err = roaCovered(roa, ips)
	}
	if err == nil && (roa != nil || aspa != nil || ext == "spl") {
		err = v.Constraints[ctx.TA].check(so.EE) // TA constraints (끔이면 nil = 통과)
	}
	if err != nil {
		v.rejectSigned(ctx, f, ext, err, so, roa, summary)
		return
	}
	if so.EE.SignedObject != f.URI {
		v.warn("EE signedObject does not match location", f.URI)
	}
	v.warnSKI(so.EE, f.URI)
	if tak != nil {
		v.checkTAK(ctx, tak, f.URI)
	}
	ee := so.EE.X509
	exp := minTime(ch.Exp, ee.NotAfter)

	v.addSigned(ctx, f, roa, aspa, ee, exp, ch, &summary)
	if !repeat {
		v.valid(ext, f.URI, ctx.TA, ctx.URI, f.Data, ee.NotBefore, ee.NotAfter, summary)
	}
}

// rejectSigned : 거부된 서명 객체. 파싱이 됐으면 (so != nil) EE 유효 기간 / sha256 / summary 도 (11-21 장승 요청,
// 'certificate is not yet valid' 가 언제 풀리는지 보려고). ROA summary 는 정상일 때 (addSigned) 와 같은 모양
func (v *validator) rejectSigned(ctx *caCtx, f mftEntry, ext string, err error, so *signedObject, roa *rpkiROA, summary any) {
	if so == nil || so.EE == nil {
		v.rejectFull(ext, f.URI, ctx.TA, ctx.URI, err, f.Data, time.Time{}, time.Time{}, nil)
		return
	}
	if roa != nil {
		summary = roaSummary(roa)
	}
	ee := so.EE.X509
	v.rejectFull(ext, f.URI, ctx.TA, ctx.URI, err, f.Data, ee.NotBefore, ee.NotAfter, summary)
}

// roaSummary : objects 의 ROA summary (asn, VRP 수, prefix 목록)
func roaSummary(roa *rpkiROA) map[string]any {
	pfx := make([]roaPrefixOut, 0, len(roa.VRPs))
	for _, r := range roa.VRPs {
		pfx = append(pfx, roaPrefixOut{r.Prefix, r.MaxLength})
	}
	return map[string]any{"asn": roa.ASN, "vrps": len(roa.VRPs), "prefixes": pfx}
}

// addSigned : ROA 의 VRP / ASPA 의 provider 를 결과에 넣음 (검사가 다 끝난 뒤 한 번에, 잠금은 defer 로 = panic 이어도 풀림)
func (v *validator) addSigned(ctx *caCtx, f mftEntry, roa *rpkiROA, aspa *rpkiASPA, ee *x509.Certificate, exp time.Time, ch chainTimes, summary *any) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case roa != nil:
		src := vrpSource{URI: f.URI, TA: ctx.TA, NB: ee.NotBefore.Unix(), NA: ee.NotAfter.Unix(),
			ChainNB: maxTime(ch.NB, ee.NotBefore).Unix(), ChainNA: exp.Unix(), Stale: ch.Stale.Unix()}
		for _, r := range roa.VRPs {
			k := vrpKey{r.ASN, r.Prefix, r.MaxLength, ctx.TA}
			// 같은 VRP 가 여러 ROA 에 있으면 늦게 만료되는 것
			if old, ok := v.vrps[k]; !ok || exp.After(old) {
				v.vrps[k] = exp
			}
			v.vrpSrc[k] = append(v.vrpSrc[k], src)
		}
		*summary = roaSummary(roa)
	case aspa != nil:
		k := aspaKey{aspa.Customer, ctx.TA}
		a := v.aspas[k]
		if a == nil {
			a = &aspaOut{Providers: map[uint32]bool{}, Expires: exp}
			v.aspas[k] = a
		}
		for _, p := range aspa.Providers {
			a.Providers[p] = true
		}
		if exp.After(a.Expires) {
			a.Expires = exp
		}
	}
}

// roaCovered : ROA 의 prefix 가 모두 EE 의 (inherit 푼) IP 자원 안에 있는지
func roaCovered(roa *rpkiROA, ips ipResources) error {
	for _, r := range roa.VRPs {
		fam := ips.V6
		if r.Prefix.Addr().Is4() {
			fam = ips.V4
		}
		if !fam.Present || !ipCovered(fam.Ranges, prefixRange(r.Prefix)) {
			return fmt.Errorf("ROA prefix %s not covered by EE resources", r.Prefix)
		}
	}
	return nil
}
