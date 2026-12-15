// SPDX-License-Identifier: Apache-2.0

package main

// quad_test.go : "quadratic complexity" 공격 (ATHENE, 12-14 메일) 시험.
// 같은 키의 CA 인증서 N 장이 같은 폴더 안의 서로 다른 manifest N 개를 가리키고, 모든 manifest 가 같은 M 개의
// 거부될 ROA (EE 자원이 CA 자원 밖) 를 나열 -> 전에는 N x M 번 서명 검증 + 거부 기록 (ppShareKey 에 manifest 가 들어 있어 공유가 안 됨).
// 평소 go test 에서는 N = M = 32 로 기록 수만 확인, HAETAE_LOAD=1 이면 크기를 키워 시간도 잼 (HAETAE_LOAD=1 go test -run TestQuadratic -v .)

import (
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"
)

// quadBuild : TA 아래 CA 인증서 n 장 (같은 키, manifest 이름만 다름) + 공유 ROA m 개 (EE 자원이 CA 자원 밖). VRP 는 0 개가 정상
func quadBuild(t *testing.T, cache string, n, m int, valid bool) *tal {
	t.Helper()
	taKey, caKey, eeKey := testKey(t, "cc-ta"), testKey(t, "cc-vic"), testKey(t, "cc-load-ee")
	as := asIDs(64500)
	ta := ccCert(t, &taKey.PublicKey, nil, taKey, ccSpec{cn: "cc-ta", serial: 1, ca: true, ip: ipBlocks(10), as: as, sia: ccCaSIA("rsync://test/ta/", ccTAMft)})
	if err := os.MkdirAll(filepath.Join(cache, "ta", "test"), 0755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cache, "ta", "test", "ta.cer"), ta.Raw, 0644)

	const pp = "rsync://test/pp/"
	const crlURI = pp + "k.crl"
	cas := make([][]byte, n)
	var first = ccCert(t, &caKey.PublicKey, ta, taKey, ccSpec{cn: "ca0", serial: 100, ca: true, ip: ipBlocks(10, 1), as: as,
		sia: ccCaSIA(pp, pp+"m0.mft"), crl: ccTACRL, aia: ccTAURI})
	caCRL := ccCRL(t, first, caKey)
	ccPut(t, cache, crlURI, caCRL)
	taFiles := map[string][]byte{}
	var cert0 = first
	for i := 0; i < n; i++ {
		c := first
		if i > 0 {
			c = ccCert(t, &caKey.PublicKey, ta, taKey, ccSpec{cn: fmt.Sprintf("ca%d", i), serial: int64(100 + i), ca: true, ip: ipBlocks(10, 1), as: as,
				sia: ccCaSIA(pp, fmt.Sprintf("%sm%d.mft", pp, i)), crl: ccTACRL, aia: ccTAURI})
		}
		cas[i] = c.Raw
		name := fmt.Sprintf("ca%d.cer", i)
		taFiles[name] = c.Raw
		ccPut(t, cache, "rsync://test/ta/"+name, c.Raw)
	}
	taCRL := ccCRL(t, ta, taKey)
	taFiles["ta.crl"] = taCRL
	ccPut(t, cache, ccTACRL, taCRL)
	ccPut(t, cache, ccTAMft, ccSigned(t, ta, taKey, "cc-ta-mft", 10, oidCTManifest, ccManifest(taFiles), ccIPInherit, ccASInherit, ccTAMft, ccTACRL, ccTAURI))

	// 공유 ROA : EE 자원 10.2/16 = CA 자원 (10.1/16) 밖 -> 서명은 맞고 자원 검사에서 거부
	eeNet := byte(2)
	if valid {
		eeNet = 1 // valid = EE 자원이 CA 자원 안 (유효한 ROA 가 N 경로로)
	}
	files := map[string][]byte{"k.crl": caCRL}
	for j := 0; j < m; j++ {
		name := fmt.Sprintf("r%05d.roa", j)
		uri := pp + name
		ee := ccCert(t, &eeKey.PublicKey, cert0, caKey, ccSpec{cn: name, serial: int64(5000 + j), ip: ipBlocks(10, eeNet), sia: ccEeSIA(uri), crl: crlURI, aia: pp + "ca0.cer"})
		roa := ccSignWith(t, ee, eeKey, oidCTROA, ccROAContent(int64(64500+j/256), 10, eeNet, byte(j%256)))
		files[name] = roa
		ccPut(t, cache, uri, roa)
	}
	mlist := ccManifest(files)
	for i := 0; i < n; i++ { // manifest EE 키는 하나를 같이 씀 (만드는 시간만 줄임)
		mu := fmt.Sprintf("%sm%d.mft", pp, i)
		ee := ccCert(t, &eeKey.PublicKey, cert0, caKey, ccSpec{cn: fmt.Sprintf("quad-mft-%d", i), serial: int64(900000 + i), ip: ccIPInherit, as: ccASInherit,
			sia: ccEeSIA(mu), crl: crlURI, aia: pp + "ca0.cer"})
		ccPut(t, cache, mu, ccSignWith(t, ee, eeKey, oidCTManifest, mlist))
	}
	spki, err := x509.MarshalPKIXPublicKey(&taKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tal{Name: "test", URIs: []string{ccTAURI}, SPKI: spki}
}

func TestQuadratic(t *testing.T) {
	// 평소 : workers 1 = 경로가 차례로 = 처음 두 경로만 전부 처리 (첫 경로는 기억 전, 둘째가 기억을 채움)
	sizes, workers := []int{32}, 1
	if os.Getenv("HAETAE_LOAD") != "" {
		sizes, workers = []int{128, 256, 512, 1024}, 32
	}
	for _, valid := range []bool{false, true} {
		for _, n := range sizes {
			cache := t.TempDir()
			tl := quadBuild(t, cache, n, n, valid)
			start := time.Now()
			vrps, v := ccRun(t, cache, tl, workers, "")
			done := v.count["roa rejected"] + v.count["roa valid"]
			t.Logf("valid=%v N=M=%d workers=%d : %.2f 초, roa 거부 %d, roa valid %d, VRP %d", valid, n, workers, time.Since(start).Seconds(),
				v.count["roa rejected"], v.count["roa valid"], len(vrps))
			want := 0
			if valid {
				want = n
			}
			if len(vrps) != want {
				t.Fatalf("VRP %d, want %d (%v)", len(vrps), want, v.count)
			}
			if workers == 1 && done != 2*n {
				t.Fatalf("roa 기록 %d, want %d (처음 두 경로만)", done, 2*n)
			}
		}
	}
}

// ---- 같은 키를 여러 발급자가 + inherit (12-15, 논문 점검 후보) ----
// 층 k (1..d) 마다 같은 키 K_k 의 CA 인증서 n 장. 1 층은 TA 가 내고 자원이 장마다 다름 (10.i/16),
// 2 층부터는 K_(k-1) 이 내고 자원 inherit = 위 경로의 자원을 그대로 -> 경로가 층마다 곱해질 수 있는 모양.
// 같은 인증서 + 같은 실제 자원은 seenCA 가 거르므로 층마다 많아야 n (인증서) x n (자원 종류) = n^2 경로, 경로마다 자식 n 장 = n^3.
// 같은 publication point + 같은 자원 경로를 건너뛰면 (sameResources) 층마다 n 경로

// layerBuild : 위 저장소를 만들고 TAL 을 돌려줌. 마지막 층에 ROA 하나 (10.0.0.0/24 = 1 층 0 번 자원의 경로만 정상)
func layerBuild(t *testing.T, cache string, n, d int) *tal {
	t.Helper()
	taKey, eeKey := testKey(t, "cc-ta"), testKey(t, "cc-load-ee")
	as := asIDs(64500)
	ta := ccCert(t, &taKey.PublicKey, nil, taKey, ccSpec{cn: "cc-ta", serial: 1, ca: true, ip: ipBlocks(10), as: as, sia: ccCaSIA("rsync://test/ta/", ccTAMft)})
	if err := os.MkdirAll(filepath.Join(cache, "ta", "test"), 0755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cache, "ta", "test", "ta.cer"), ta.Raw, 0644)

	pp := func(k int) string { return fmt.Sprintf("rsync://test/l%d/", k) }
	issuer, issuerKey, issuerCRL := ta, taKey, ccTACRL
	files := map[string][]byte{} // 지금 층 인증서를 나열할 manifest (위 층의 것)
	putMft := func(cert0 *x509.Certificate, key *rsa.PrivateKey, mftURI, crlURI string, files map[string][]byte, serial int64) {
		ee := ccCert(t, &eeKey.PublicKey, cert0, key, ccSpec{cn: mftURI, serial: serial, ip: ccIPInherit, as: ccASInherit, sia: ccEeSIA(mftURI), crl: crlURI, aia: "rsync://x/"})
		ccPut(t, cache, mftURI, ccSignWith(t, ee, eeKey, oidCTManifest, ccManifest(files)))
	}
	for k := 1; k <= d; k++ {
		key := testKey(t, fmt.Sprintf("layer-%d", k))
		var cert0 *x509.Certificate
		for i := 0; i < n; i++ {
			ip, asr := ccIPInherit, ccASInherit
			if k == 1 {
				ip, asr = ipBlocks(10, byte(i)), as
			}
			c := ccCert(t, &key.PublicKey, issuer, issuerKey, ccSpec{cn: fmt.Sprintf("l%d-%d", k, i), serial: int64(k*1000 + i), ca: true, ip: ip, as: asr,
				sia: ccCaSIA(pp(k), pp(k)+"m.mft"), crl: issuerCRL, aia: "rsync://x/"})
			if i == 0 {
				cert0 = c
			}
			name := fmt.Sprintf("c%d.cer", i)
			files[name] = c.Raw
			dir := "rsync://test/ta/"
			if k > 1 {
				dir = pp(k - 1)
			}
			ccPut(t, cache, dir+name, c.Raw)
		}
		// 위 층 (또는 TA) 의 CRL + manifest
		crl := ccCRL(t, issuer, issuerKey)
		files[path.Base(issuerCRL)] = crl
		ccPut(t, cache, issuerCRL, crl)
		mft := ccTAMft
		if k > 1 {
			mft = pp(k-1) + "m.mft"
		}
		putMft(issuer, issuerKey, mft, issuerCRL, files, int64(900000+k))
		issuer, issuerKey, issuerCRL, files = cert0, key, pp(k)+"k.crl", map[string][]byte{}
	}
	// 마지막 층 : ROA 하나 + CRL + manifest
	roaURI := pp(d) + "r.roa"
	ee := ccCert(t, &eeKey.PublicKey, issuer, issuerKey, ccSpec{cn: "roa", serial: 99, ip: ipBlocks(10, 0), sia: ccEeSIA(roaURI), crl: issuerCRL, aia: "rsync://x/"})
	files["r.roa"] = ccSignWith(t, ee, eeKey, oidCTROA, ccROAContent(64500, 10, 0, 0))
	ccPut(t, cache, roaURI, files["r.roa"])
	crl := ccCRL(t, issuer, issuerKey)
	files["k.crl"] = crl
	ccPut(t, cache, issuerCRL, crl)
	putMft(issuer, issuerKey, pp(d)+"m.mft", issuerCRL, files, 999999)

	spki, err := x509.MarshalPKIXPublicKey(&taKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tal{Name: "test", URIs: []string{ccTAURI}, SPKI: spki}
}

func TestMultiIssuerLayers(t *testing.T) {
	type sz struct{ n, d int }
	sizes := []sz{{8, 3}}
	if os.Getenv("HAETAE_LOAD") != "" {
		sizes = []sz{{16, 4}, {32, 4}, {32, 8}, {64, 4}}
	}
	for _, s := range sizes {
		cache := t.TempDir()
		tl := layerBuild(t, cache, s.n, s.d)
		start := time.Now()
		vrps, v := ccRun(t, cache, tl, 32, "")
		paths := v.count["mft valid"]
		// 같은 publication point + 같은 자원 경로는 건너뜀 (sameResources) = 층마다 자원 종류 n 개 x 많아야 (1 + maxResRedo) 번
		max := 1 + s.n + (s.d-1)*s.n*(1+maxResRedo)
		t.Logf("n=%d d=%d : %.2f 초, manifest 경로 %d (상한 %d), 건너뜀 %d, VRP %d", s.n, s.d, time.Since(start).Seconds(),
			paths, max, v.count["warn: publication point already processed with the same resources, skipped"], len(vrps))
		if len(vrps) != 1 {
			t.Fatalf("VRP %d, want 1 (%v)", len(vrps), v.count)
		}
		if paths > max {
			t.Fatalf("경로 %d 가 상한 %d 를 넘음", paths, max)
		}
	}
}
