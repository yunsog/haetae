// SPDX-License-Identifier: Apache-2.0

package main

// api_list.go : 쪽 목록 API (11-20 장승 요청, docs/api.md 와 같게 유지)
//
//   GET  /api/v1/vrps          VRP 쪽 목록 (as / prefix + match 로 거름)
//   GET  /api/v1/aspas         ASPA 쪽 목록 (as = customer 이거나 provider)
//   GET  /api/v1/router-keys   라우터 키 쪽 목록 (as / ski 로 거름)
//
// 공통 : limit (기본 100, 상한 1000), offset (0 부터), serial (주면 지금 serial 과 같아야 함, 다르면 409)
// 답 = {session, serial, total, offset, limit, <목록>}. 순서 = /json-delta 전체와 같은 고정 순서 (같은 serial 안에서 바뀌지 않음)
// 목록 하나를 쪽으로 넘기는 동안 회차가 바뀌면 쪽 사이에 항목이 밀리므로, 받는 쪽은 첫 쪽의 serial 을 다음 쪽에 넣어 409 면 처음부터.

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListLimit = 100
	maxListLimit     = 1000
)

// listArgs : 쪽 목록 공통 인자
type listArgs struct {
	limit, offset int
}

// listSnap : 한 회차의 집합과 그 serial (같은 잠금 안에서 읽음, json-delta 와 같음)
type listSnap struct {
	cur     *payloadSet
	view    *queryView
	session uint16
	serial  uint32
}

// listStart : 공통 인자를 읽고 지금 회차를 잡음. 잘못되면 답을 쓰고 ok = false
func (d *daemon) listStart(w http.ResponseWriter, r *http.Request) (a listArgs, s listSnap, ok bool) {
	q := r.URL.Query()
	a.limit = defaultListLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxListLimit {
			http.Error(w, fmt.Sprintf("bad limit (1..%d)", maxListLimit), 400)
			return a, s, false
		}
		a.limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, "bad offset", 400)
			return a, s, false
		}
		a.offset = n
	}
	// current() 와 같은 잠금 순서 (d.mu -> st.mu) 로 집합 / 조회 결과 / serial 을 한 번에
	d.mu.Lock()
	d.st.mu.RLock()
	s.cur, s.view, s.session, s.serial = d.st.Cur, d.view, d.st.Session, d.st.Serial
	d.st.mu.RUnlock()
	d.mu.Unlock()
	if s.cur == nil {
		noData(w)
		return a, s, false
	}
	if v := q.Get("serial"); v != "" {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			http.Error(w, "bad serial", 400)
			return a, s, false
		}
		if uint32(n) != s.serial {
			http.Error(w, fmt.Sprintf("serial %d is not current (%d), start again from offset 0", n, s.serial), http.StatusConflict)
			return a, s, false
		}
	}
	return a, s, true
}

// page : 전체 n 개 중 이번 쪽의 [from, to)
func (a listArgs) page(n int) (from, to int) {
	from = min(a.offset, n)
	to = min(from+a.limit, n)
	return from, to
}

func writeList(w http.ResponseWriter, a listArgs, s listSnap, total int, name string, items any) {
	writeJSON(w, map[string]any{
		"session": s.session, "serial": s.serial, "generatedTime": s.cur.Built.UTC().Format(time.RFC3339),
		"total": total, "offset": a.offset, "limit": a.limit, name: items,
	})
}

// ---- VRP ----

// vrpItem : /api/v1/prefix 의 항목에서 roas 를 뺀 모양
type vrpItem struct {
	ASN       uint32       `json:"asn"`
	Prefix    netip.Prefix `json:"prefix"`
	MaxLength int          `json:"maxLength"`
	TA        string       `json:"ta"`
	Expires   int64        `json:"expires"`
}

// prefixMatch : VRP prefix k 가 찾는 prefix p 에 맞는지
//
//	exact = 같음, lspec = p 를 덮음 (같은 것 포함), mspec = p 안 (같은 것 포함), any = lspec 또는 mspec
func prefixMatch(match string, p, k netip.Prefix) bool {
	if k.Addr().Is4() != p.Addr().Is4() {
		return false
	}
	lspec := k.Bits() <= p.Bits() && k.Contains(p.Addr())
	mspec := k.Bits() >= p.Bits() && p.Contains(k.Addr())
	switch match {
	case "exact":
		return k == p
	case "lspec":
		return lspec
	case "mspec":
		return mspec
	}
	return lspec || mspec
}

// vrpMatches : 조건에 맞는 Full 의 위치 (Full 순서). 조건이 없으면 nil (= 전체)
//   - as 가 있으면 그 AS 의 위치에서 prefix 조건으로 거름
//   - prefix 만 있으면 Full 이 prefix 순이라 덮는 것 (길이마다 찾기) + 안쪽 (p 부터 이어진 구간) 만 봄
func vrpMatches(cur *payloadSet, asn uint32, hasAS bool, p netip.Prefix, hasPfx bool, match string) []int32 {
	if hasAS {
		var out []int32
		for _, i := range cur.asnPos(asn) {
			if !hasPfx || prefixMatch(match, p, cur.Full[i].Prefix) {
				out = append(out, i)
			}
		}
		return out
	}
	out := []int32{}
	full := cur.Full
	// 덮는 것 (p 보다 짧은 것) : 길이 0 .. p.Bits()-1 의 상위 prefix 마다. 길이 순으로 돌면 Full 순서 그대로
	if match == "lspec" || match == "any" {
		for l := 0; l < p.Bits(); l++ {
			up, _ := p.Addr().Prefix(l)
			for i := fullLower(full, up); i < len(full) && full[i].Prefix == up; i++ {
				out = append(out, int32(i))
			}
		}
	}
	// 같은 것 + 안쪽 : p 부터 p 안에 있는 동안 (덮는 것보다 모두 뒤)
	for i := fullLower(full, p); i < len(full); i++ {
		k := full[i].Prefix
		if k.Addr().Is4() != p.Addr().Is4() || !p.Contains(k.Addr()) {
			break
		}
		if k == p || ((match == "mspec" || match == "any") && k.Bits() > p.Bits()) {
			out = append(out, int32(i))
		}
	}
	return out
}

// GET /api/v1/vrps?as=&prefix=&match=exact|lspec|mspec|any&limit=&offset=&serial=
// 같은 (asn, prefix, maxLength) 가 여러 TA 에 있으면 TA 마다 한 항목 (/api/v1/prefix 와 같음)
func (d *daemon) handleVRPList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var asn uint32
	var p netip.Prefix
	hasAS, hasPfx := q.Get("as") != "", q.Get("prefix") != ""
	if hasAS {
		n, err := parseASN(q.Get("as"))
		if err != nil {
			http.Error(w, "bad as", 400)
			return
		}
		asn = n
	}
	if hasPfx {
		pp, err := netip.ParsePrefix(q.Get("prefix"))
		if err != nil || pp != pp.Masked() {
			http.Error(w, "bad prefix", 400)
			return
		}
		p = pp
	}
	match := q.Get("match")
	switch match {
	case "":
		match = "exact"
	case "exact", "lspec", "mspec", "any":
	default:
		http.Error(w, "bad match (exact, lspec, mspec, any)", 400)
		return
	}
	a, s, ok := d.listStart(w, r)
	if !ok {
		return
	}
	cur := s.cur
	items := []vrpItem{}
	add := func(k vrpKey) {
		items = append(items, vrpItem{k.ASN, k.Prefix, k.MaxLength, k.TA, cur.FullExp[k].Unix()})
	}
	total := len(cur.Full)
	if hasAS || hasPfx {
		pos := vrpMatches(cur, asn, hasAS, p, hasPfx, match)
		total = len(pos)
		from, to := a.page(total)
		for _, i := range pos[from:to] {
			add(cur.Full[i])
		}
	} else {
		from, to := a.page(total)
		for _, k := range cur.Full[from:to] {
			add(k)
		}
	}
	writeList(w, a, s, total, "vrps", items)
}

// ---- ASPA ----

// aspaItem : 고객 AS 하나 (TA 합친 provider = RTR / json-delta 와 같음)
//
//	ta = 이 고객 AS 의 ASPA 가 있는 TA (여럿이면 쉼표로, SLURM 으로 더한 것은 "slurm")
//	expires = 그 TA 들의 ASPA 중 가장 이른 만료 (unix 초)
//	재시작 / 판 올리기 직후 조회 결과 (view) 를 다시 만드는 동안 (1 ~ 2 분) 은 TA 를 모름 -> ta "", expires 0
type aspaItem struct {
	Customer  uint32   `json:"customer"`
	Providers []uint32 `json:"providers"`
	TA        string   `json:"ta"`
	Expires   int64    `json:"expires"`
}

func newASPAItem(s listSnap, c uint32) aspaItem {
	it := aspaItem{Customer: c, Providers: s.cur.ASPAs[c]}
	if s.view == nil {
		return it
	}
	var tas []string
	var exp time.Time
	// 출처 ASPA 객체의 TA 마다 (/api/v1/as 의 aspa.sources 와 같은 찾기)
	for _, obj := range s.view.aspaObjects(c) {
		o := s.view.ASPAs[aspaKey{c, obj.TA}]
		if o == nil || slices.Contains(tas, obj.TA) {
			continue
		}
		tas = append(tas, obj.TA)
		if exp.IsZero() || o.Expires.Before(exp) {
			exp = o.Expires
		}
	}
	sort.Strings(tas)
	if len(tas) == 0 { // 검증 결과에 없음 = SLURM 으로 더한 것 (VRP 와 같은 만료)
		tas, exp = []string{"slurm"}, s.cur.Built.Add(24*time.Hour)
	}
	it.TA, it.Expires = strings.Join(tas, ","), exp.Unix()
	return it
}

// hasASN : 오름차순 목록 ps 에 a 가 있는지
func hasASN(ps []uint32, a uint32) bool {
	i := sort.Search(len(ps), func(i int) bool { return ps[i] >= a })
	return i < len(ps) && ps[i] == a
}

// GET /api/v1/aspas?as=&limit=&offset=&serial= : as = customer 이거나 provider 인 것
func (d *daemon) handleASPAList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var asn uint32
	hasAS := q.Get("as") != ""
	if hasAS {
		n, err := parseASN(q.Get("as"))
		if err != nil {
			http.Error(w, "bad as", 400)
			return
		}
		asn = n
	}
	a, s, ok := d.listStart(w, r)
	if !ok {
		return
	}
	cs := sortedASPACustomers(s.cur) // 약 4 천 개, 요청마다 정렬해도 가벼움
	if hasAS {
		var m []uint32
		for _, c := range cs {
			if c == asn || hasASN(s.cur.ASPAs[c], asn) {
				m = append(m, c)
			}
		}
		cs = m
	}
	from, to := a.page(len(cs))
	items := []aspaItem{}
	for _, c := range cs[from:to] {
		items = append(items, newASPAItem(s, c))
	}
	writeList(w, a, s, len(cs), "aspas", items)
}

// ---- 라우터 키 ----

type routerKeyItem struct {
	ASN     uint32 `json:"asn"`
	SKI     string `json:"ski"`    // 대문자 hex (/json-delta 의 SKI 와 같음)
	PubKey  string `json:"pubkey"` // SPKI DER base64
	TA      string `json:"ta"`
	Expires int64  `json:"expires"`
}

// GET /api/v1/router-keys?as=&ski=&limit=&offset=&serial=
func (d *daemon) handleRouterKeyList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var asn uint32
	hasAS := q.Get("as") != ""
	if hasAS {
		n, err := parseASN(q.Get("as"))
		if err != nil {
			http.Error(w, "bad as", 400)
			return
		}
		asn = n
	}
	var ski []byte
	if v := q.Get("ski"); v != "" {
		b, err := hex.DecodeString(strings.ReplaceAll(v, ":", ""))
		if err != nil || len(b) != 20 {
			http.Error(w, "bad ski (40 hex digits)", 400)
			return
		}
		ski = b
	}
	a, s, ok := d.listStart(w, r)
	if !ok {
		return
	}
	var ks []rtrKey
	for _, k := range s.cur.sortedKeys() { // 수백 개
		if (!hasAS || k.ASN == asn) && (ski == nil || string(k.SKI[:]) == string(ski)) {
			ks = append(ks, k)
		}
	}
	from, to := a.page(len(ks))
	items := []routerKeyItem{}
	for _, k := range ks[from:to] {
		// 조회 결과를 다시 만드는 동안은 TA 를 모름 (ta "", expires 0), 결과에 없으면 SLURM 으로 더한 것
		it := routerKeyItem{ASN: k.ASN, SKI: fmt.Sprintf("%X", k.SKI), PubKey: base64.StdEncoding.EncodeToString([]byte(k.SPKI))}
		if s.view != nil {
			it.TA, it.Expires = "slurm", s.cur.Built.Add(24*time.Hour).Unix()
			for _, rk := range s.view.RKeys {
				if rk.ASN == k.ASN && string(rk.SKI) == string(k.SKI[:]) {
					it.TA, it.Expires = rk.TA, rk.Expires.Unix()
					break
				}
			}
		}
		items = append(items, it)
	}
	writeList(w, a, s, len(ks), "keys", items)
}
