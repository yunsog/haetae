// SPDX-License-Identifier: Apache-2.0

package main

// api_list_test.go : 쪽 목록 API (/api/v1/vrps, /aspas, /router-keys)

import (
	"net/http/httptest"
	"testing"
	"time"
)

// vrpPrefixes : 답의 vrps 를 "prefix ta" 로
func vrpPrefixes(m map[string]any) []string {
	var out []string
	for _, x := range m["vrps"].([]any) {
		v := x.(map[string]any)
		out = append(out, v["prefix"].(string)+" "+v["ta"].(string))
	}
	return out
}

func TestAPIVRPList(t *testing.T) {
	h := testDaemon(t).apiHandler()
	// serial 1 의 Full 순서 : 1.0.0.0/8, 1.1.0.0/16 arin, 1.1.0.0/16 ripe, 1.1.1.0/24, 10.0.0.0/8, 2001:db8::/32
	_, m := get(t, h, "GET", "/api/v1/vrps?limit=2&offset=1", "")
	if m["total"].(float64) != 6 || m["serial"].(float64) != 1 || m["session"].(float64) != 7 {
		t.Fatalf("head %v %v %v", m["total"], m["serial"], m["session"])
	}
	if got := vrpPrefixes(m); len(got) != 2 || got[0] != "1.1.0.0/16 arin" || got[1] != "1.1.0.0/16 ripe" {
		t.Errorf("page %v", got)
	}
	if _, ok := m["vrps"].([]any)[0].(map[string]any)["roas"]; ok {
		t.Errorf("roas must not be in list items")
	}
	// offset 이 끝을 넘으면 빈 목록
	if _, m = get(t, h, "GET", "/api/v1/vrps?offset=100", ""); len(m["vrps"].([]any)) != 0 || m["total"].(float64) != 6 {
		t.Errorf("past end %v", m)
	}

	cases := []struct {
		q    string
		want []string
	}{
		{"as=AS64500", []string{"1.1.0.0/16 arin", "1.1.0.0/16 ripe"}},
		{"prefix=1.1.0.0/16", []string{"1.1.0.0/16 arin", "1.1.0.0/16 ripe"}}, // match 기본 = exact
		{"prefix=1.1.0.0/16&match=lspec", []string{"1.0.0.0/8 apnic", "1.1.0.0/16 arin", "1.1.0.0/16 ripe"}},
		{"prefix=1.1.0.0/16&match=mspec", []string{"1.1.0.0/16 arin", "1.1.0.0/16 ripe", "1.1.1.0/24 apnic"}},
		{"prefix=1.1.0.0/16&match=any", []string{"1.0.0.0/8 apnic", "1.1.0.0/16 arin", "1.1.0.0/16 ripe", "1.1.1.0/24 apnic"}},
		{"prefix=1.1.0.0/16&match=any&as=13335", []string{"1.0.0.0/8 apnic", "1.1.1.0/24 apnic"}},
		{"prefix=2001:db8::/48&match=lspec", []string{"2001:db8::/32 ripe"}},
		{"prefix=0.0.0.0/0&match=mspec&offset=4", []string{"10.0.0.0/8 ripe"}}, // IPv4 만
	}
	for _, c := range cases {
		code, m := get(t, h, "GET", "/api/v1/vrps?"+c.q, "")
		if code != 200 {
			t.Errorf("%s: code %d", c.q, code)
			continue
		}
		got := vrpPrefixes(m)
		if len(got) != len(c.want) {
			t.Errorf("%s: %v", c.q, got)
			continue
		}
		for i := range c.want {
			if i >= len(got) || got[i] != c.want[i] {
				t.Errorf("%s: %v want %v", c.q, got, c.want)
				break
			}
		}
	}

	for _, q := range []string{"limit=0", "limit=1001", "offset=-1", "match=near&prefix=1.0.0.0/8", "prefix=1.1.1.1/16", "as=x"} {
		if code, _ := get(t, h, "GET", "/api/v1/vrps?"+q, ""); code != 400 {
			t.Errorf("%s: code %d", q, code)
		}
	}
	// serial : 지금 (1) 이면 그대로, 다르면 409
	if code, _ := get(t, h, "GET", "/api/v1/vrps?serial=1", ""); code != 200 {
		t.Errorf("serial current code %d", code)
	}
	if code, _ := get(t, h, "GET", "/api/v1/vrps?serial=0", ""); code != 409 {
		t.Errorf("serial old code %d", code)
	}
}

func TestAPIASPAAndKeyList(t *testing.T) {
	d := testDaemon(t)
	h := d.apiHandler()
	_, m := get(t, h, "GET", "/api/v1/aspas?as=174", "") // provider 로 찾기
	if m["total"].(float64) != 1 {
		t.Fatalf("aspas as=174 %v", m)
	}
	a := m["aspas"].([]any)[0].(map[string]any)
	if a["customer"].(float64) != 64500 || len(a["providers"].([]any)) != 1 || a["ta"] != "slurm" {
		t.Errorf("aspa item %v", a)
	}
	// 출처 ASPA 객체가 있으면 그 TA (testDaemon 의 b.asa = ripe). 전에는 payloadSet.TAs (채우지 않는 칸) 로 찾아 언제나 slurm 이었음
	d.view.ASPAs[aspaKey{64500, "ripe"}] = &aspaOut{Expires: time.Unix(1800000000, 0)}
	_, m = get(t, h, "GET", "/api/v1/aspas", "")
	if a := m["aspas"].([]any)[0].(map[string]any); a["ta"] != "ripe" || a["expires"].(float64) != 1800000000 {
		t.Errorf("aspa ta from source %v", a)
	}
	// 조회 결과를 다시 만드는 동안 (view = nil) 은 TA 를 모름 : slurm 이라고 하지 않음
	v := d.view
	d.view = nil
	_, m = get(t, h, "GET", "/api/v1/aspas", "")
	if a := m["aspas"].([]any)[0].(map[string]any); a["ta"] != "" || a["expires"].(float64) != 0 {
		t.Errorf("aspa without view %v", a)
	}
	d.view = v
	if _, m = get(t, h, "GET", "/api/v1/aspas?as=13335", ""); m["total"].(float64) != 0 {
		t.Errorf("serial 1 has no 13335 provider: %v", m)
	}

	var k1, k2 rtrKey
	k1.ASN, k1.SKI[0], k1.SPKI = 65001, 0xAB, "k1"
	k2.ASN, k2.SKI[0], k2.SPKI = 65002, 0xCD, "k2"
	d.st.Cur.Keys[k1], d.st.Cur.Keys[k2] = true, true
	d.view.RKeys = []routerKeyOut{{routerKey: routerKey{ASN: 65001, SKI: k1.SKI[:]}, TA: "arin"}}
	_, m = get(t, h, "GET", "/api/v1/router-keys", "")
	if m["total"].(float64) != 2 {
		t.Fatalf("keys %v", m)
	}
	_, m = get(t, h, "GET", "/api/v1/router-keys?ski=cd00000000000000000000000000000000000000", "")
	if ks := m["keys"].([]any); len(ks) != 1 || ks[0].(map[string]any)["asn"].(float64) != 65002 {
		t.Errorf("ski filter %v", m)
	}
	_, m = get(t, h, "GET", "/api/v1/router-keys?as=65001", "")
	if ks := m["keys"].([]any); len(ks) != 1 || ks[0].(map[string]any)["ta"] != "arin" {
		t.Errorf("as filter %v", m)
	}
	if code, _ := get(t, h, "GET", "/api/v1/router-keys?ski=AB", ""); code != 400 {
		t.Errorf("short ski code %d", code)
	}
}

// 공개 쪽 : 주소마다 종류별 1 초에 한 번
func TestAPIListPublicLimit(t *testing.T) {
	h := testDaemon(t).publicHandler()
	call := func(path string) int {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = "192.0.2.1:1000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := call("/api/v1/vrps"); c != 200 {
		t.Fatalf("first %d", c)
	}
	if c := call("/api/v1/vrps?offset=100"); c != 429 {
		t.Errorf("second %d", c)
	}
	if c := call("/api/v1/aspas"); c != 200 { // 종류가 다르면 따로
		t.Errorf("aspas %d", c)
	}
}
