// SPDX-License-Identifier: Apache-2.0

package main

// confirming_ca_test.go : 공격자 CA 가 피해 CA 를 흉내 내는 경로 (rpki-client "Confirming CAs" 커밋이 막는 경쟁) 가
// 해태에서 피해자 VRP 를 가리지 못하는지. 작은 합성 저장소를 시험 안에서 만들어 -validate 와 같은 길로 돌림
//
//	TA --+-- 피해 CA (v.mft, ROA 10.1.0.0/16)
//	     +-- 공격자 CA (a.mft, ROA 10.2.0.0/16) -- 가짜 (mode 별)
//
// fake : 피해 CA 와 같은 공개키 / SIA 를 넣은 자식 CA 인증서 (공격자 키로 서명 = 발급은 정상), fake3 = 그런 인증서 세 장
// copy : 진짜 피해 CA 인증서 파일을 그대로 복사해 공격자 manifest 에 나열

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// 합성 저장소 위치 (모두 rsync://test/ 아래)
const (
	ccTAURI   = "rsync://test/ta/ta.cer"
	ccTAMft   = "rsync://test/ta/ta.mft"
	ccTACRL   = "rsync://test/ta/ta.crl"
	ccVicURI  = "rsync://test/ta/victim.cer"
	ccAtkURI  = "rsync://test/ta/attacker.cer"
	ccVicMft  = "rsync://test/victim/v.mft"
	ccVicCRL  = "rsync://test/victim/v.crl"
	ccAtkMft  = "rsync://test/attacker/a.mft"
	ccAtkCRL  = "rsync://test/attacker/a.crl"
	ccFakeURI = "rsync://test/attacker/fake.cer"
	ccMidURI  = "rsync://test/ta/mid.cer"
	ccMidMft  = "rsync://test/mid/m.mft"
	ccMidCRL  = "rsync://test/mid/m.crl"
	ccVicURI2 = "rsync://test/mid/victim.cer"    // deep 일 때 피해 CA 인증서 위치
	ccChURI   = "rsync://test/victim/vchild.cer" // 피해 CA 의 자식 CA (자원 inherit)
	ccChMft   = "rsync://test/vchild/c.mft"
	ccChCRL   = "rsync://test/vchild/c.crl"
)

var (
	ccIPInherit = tlv(0x30, tlv(0x30, tlv(0x04, []byte{0, 1}), tlv(0x05)))
	ccASInherit = tlv(0x30, tlv(0xa0, tlv(0x05)))
)

func ccSKI(pub *rsa.PublicKey) []byte {
	h := sha1.Sum(x509.MarshalPKCS1PublicKey(pub))
	return h[:]
}

// ccSpec : 시험용 인증서 한 장의 내용
type ccSpec struct {
	cn       string
	serial   int64
	ca       bool
	ip, as   []byte // 자원 확장 DER (nil = 없음)
	sia      []byte // SIA 확장 값 (nil = 없음)
	crl, aia string // "" = 없음 (TA)
}

func ccCaSIA(repo, mft string) []byte {
	return tlv(0x30,
		tlv(0x30, derOID(oidADCARepository), tlv(0x86, []byte(repo))),
		tlv(0x30, derOID(oidADManifest), tlv(0x86, []byte(mft))))
}

func ccEeSIA(uri string) []byte {
	return tlv(0x30, tlv(0x30, derOID(oidADSignedObject), tlv(0x86, []byte(uri))))
}

// ccCert : 공개키 pub 를 가진 인증서를 issuer (nil = 자체 서명) 의 키로 서명
func ccCert(t *testing.T, pub *rsa.PublicKey, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, s ccSpec) *x509.Certificate {
	t.Helper()
	ext := []pkix.Extension{{Id: oidExtPolicies, Critical: true, Value: tlv(0x30, tlv(0x30, derOID(oidPolicyRPKI)))}}
	if s.sia != nil {
		ext = append(ext, pkix.Extension{Id: oidExtSIA, Value: s.sia})
	}
	if s.as != nil {
		ext = append(ext, pkix.Extension{Id: oidExtASNum, Critical: true, Value: s.as})
	}
	if s.ip != nil {
		ext = append(ext, pkix.Extension{Id: oidExtIPAddr, Critical: true, Value: s.ip})
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(s.serial), Subject: pkix.Name{CommonName: s.cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, SubjectKeyId: ccSKI(pub), ExtraExtensions: ext,
	}
	if s.ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tmpl.BasicConstraintsValid, tmpl.IsCA, tmpl.MaxPathLen = true, true, -1
	}
	if s.crl != "" {
		tmpl.CRLDistributionPoints = []string{s.crl}
		tmpl.IssuingCertificateURL = []string{s.aia}
	}
	parent := issuer
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// ccCRL : 폐기 없는 CRL
func ccCRL(t *testing.T, issuer *x509.Certificate, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(24 * time.Hour),
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// ccSigned : issuer 가 낸 EE 로 서명한 CMS 객체 (manifest / ROA). eeIP / eeAS = EE 자원
func ccSigned(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, eeName string, serial int64,
	ct asn1.ObjectIdentifier, content, eeIP, eeAS []byte, uri, crl, aia string) []byte {
	t.Helper()
	ee := testKey(t, eeName)
	eeCert := ccCert(t, &ee.PublicKey, issuer, issuerKey, ccSpec{cn: eeName, serial: serial, ip: eeIP, as: eeAS, sia: ccEeSIA(uri), crl: crl, aia: aia})
	md := sha256.Sum256(content)
	attrs := [][]byte{
		tlv(0x30, derOID(oidAttrCType), tlv(0x31, derOID(ct))),
		tlv(0x30, derOID(oidAttrDigest), tlv(0x31, tlv(0x04, md[:]))),
		tlv(0x30, derOID(oidAttrSignTime), tlv(0x31, tlv(0x17, []byte(time.Now().UTC().Format("060102150405Z"))))),
	}
	sort.Slice(attrs, func(i, j int) bool { return bytes.Compare(attrs[i], attrs[j]) < 0 })
	signed := tlv(0x31, attrs...)
	h := sha256.Sum256(signed)
	sig, err := rsa.SignPKCS1v15(rand.Reader, ee, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	signerInfo := tlv(0x30, derInt(3), tlv(0x80, ccSKI(&ee.PublicKey)), tlv(0x30, derOID(oidSHA256)),
		append([]byte{0xa0}, signed[1:]...), tlv(0x30, derOID(oidRSA), []byte{5, 0}), tlv(0x04, sig))
	sd := tlv(0x30, derInt(3), tlv(0x31, tlv(0x30, derOID(oidSHA256))),
		tlv(0x30, derOID(ct), tlv(0xa0, tlv(0x04, content))),
		tlv(0xa0, eeCert.Raw), tlv(0x31, signerInfo))
	return tlv(0x30, derOID(oidSignedData), tlv(0xa0, sd))
}

// ccManifest : manifest eContent (번호 1, 파일 이름 + sha256)
func ccManifest(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var list [][]byte
	for _, n := range names {
		h := sha256.Sum256(files[n])
		list = append(list, tlv(0x30, tlv(0x16, []byte(n)), tlv(0x03, append([]byte{0}, h[:]...))))
	}
	gt := func(d time.Time) []byte { return tlv(0x18, []byte(d.UTC().Format("20060102150405Z"))) }
	return tlv(0x30, derInt(1), gt(time.Now().Add(-time.Hour)), gt(time.Now().Add(24*time.Hour)),
		derOID(oidSHA256), tlv(0x30, list...))
}

// ccROAContent : 접두어 하나 (앞 바이트들 = prefix) 에 대한 ROA eContent
func ccROAContent(as int64, prefix ...byte) []byte {
	return tlv(0x30, derInt(as),
		tlv(0x30, tlv(0x30, tlv(0x04, []byte{0, 1}), tlv(0x30, tlv(0x30, tlv(0x03, append([]byte{0}, prefix...)))))))
}

func ccPut(t *testing.T, cache, uri string, data []byte) {
	t.Helper()
	p := filepath.Join(cache, filepath.FromSlash(uri[len("rsync://"):]))
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0644); err != nil {
		t.Fatal(err)
	}
}

// ccBuild : mode (fake / copy) 에 맞는 합성 저장소를 cache 에 만들고 TAL 을 돌려줌
// deep : 피해 CA 를 중간 CA 밑에 둠 (공격자 경로가 한 단계 짧아 workers=1 에서 가짜가 먼저 처리됨)
func ccBuild(t *testing.T, cache, mode string, deep bool) *tal {
	t.Helper()
	taKey, vicKey, atkKey := testKey(t, "cc-ta"), testKey(t, "cc-vic"), testKey(t, "cc-atk")
	as := asIDs(64500)

	// TA, 공격자 CA, (deep : 중간 CA), 피해 CA (진짜)
	ta := ccCert(t, &taKey.PublicKey, nil, taKey, ccSpec{cn: "cc-ta", serial: 1, ca: true, ip: ipBlocks(10), as: as, sia: ccCaSIA("rsync://test/ta/", ccTAMft)})
	atk := ccCert(t, &atkKey.PublicKey, ta, taKey, ccSpec{cn: "cc-attacker", serial: 3, ca: true, ip: ipBlocks(10, 2), as: as,
		sia: ccCaSIA("rsync://test/attacker/", ccAtkMft), crl: ccTACRL, aia: ccTAURI})
	vicParent, vicParentKey, vicCRLURI, vicParentURI, vicURI := ta, taKey, ccTACRL, ccTAURI, ccVicURI
	var mid *x509.Certificate
	if deep {
		midKey := testKey(t, "cc-mid")
		mid = ccCert(t, &midKey.PublicKey, ta, taKey, ccSpec{cn: "cc-mid", serial: 4, ca: true, ip: ipBlocks(10, 1), as: as,
			sia: ccCaSIA("rsync://test/mid/", ccMidMft), crl: ccTACRL, aia: ccTAURI})
		vicParent, vicParentKey, vicCRLURI, vicParentURI, vicURI = mid, midKey, ccMidCRL, ccMidURI, ccVicURI2
	}
	vic := ccCert(t, &vicKey.PublicKey, vicParent, vicParentKey, ccSpec{cn: "cc-victim", serial: 2, ca: true, ip: ipBlocks(10, 1), as: as,
		sia: ccCaSIA("rsync://test/victim/", ccVicMft), crl: vicCRLURI, aia: vicParentURI})

	// TA 인증서 (캐시의 ta/<이름>/) + TA 의 publication point
	if err := os.MkdirAll(filepath.Join(cache, "ta", "test"), 0755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cache, "ta", "test", "ta.cer"), ta.Raw, 0644)
	taCRL := ccCRL(t, ta, taKey)
	taFiles := map[string][]byte{"ta.crl": taCRL, "attacker.cer": atk.Raw}
	ccPut(t, cache, ccAtkURI, atk.Raw)
	if deep {
		taFiles["mid.cer"] = mid.Raw
		ccPut(t, cache, ccMidURI, mid.Raw)
		// 중간 CA 의 publication point : 피해 CA 인증서
		mCRL := ccCRL(t, mid, vicParentKey)
		mFiles := map[string][]byte{"m.crl": mCRL, "victim.cer": vic.Raw}
		mMft := ccSigned(t, mid, vicParentKey, "cc-mid-mft", 11, oidCTManifest, ccManifest(mFiles), ccIPInherit, ccASInherit, ccMidMft, ccMidCRL, ccMidURI)
		ccPut(t, cache, ccMidMft, mMft)
		ccPut(t, cache, ccMidCRL, mCRL)
	} else {
		taFiles["victim.cer"] = vic.Raw
	}
	taMft := ccSigned(t, ta, taKey, "cc-ta-mft", 10, oidCTManifest, ccManifest(taFiles), ccIPInherit, ccASInherit, ccTAMft, ccTACRL, ccTAURI)
	ccPut(t, cache, ccTAMft, taMft)
	ccPut(t, cache, ccTACRL, taCRL)
	ccPut(t, cache, vicURI, vic.Raw)

	// 피해 CA 의 publication point : ROA 10.1.0.0/16 AS64500
	// + 자원을 inherit 하는 자식 CA (vchild.cer, 그 아래 ROA 10.1.5.0/24) : 가짜 경로로 먼저 처리되면
	// 공격자 자원을 물려받으므로, 진짜 경로에서 다시 처리되어야 함
	vCRL := ccCRL(t, vic, vicKey)
	vROA := ccSigned(t, vic, vicKey, "cc-vic-roa", 20, oidCTROA, ccROAContent(64500, 10, 1), ipBlocks(10, 1), nil, "rsync://test/victim/v.roa", ccVicCRL, ccVicURI)
	chKey := testKey(t, "cc-vchild")
	vchild := ccCert(t, &chKey.PublicKey, vic, vicKey, ccSpec{cn: "cc-vchild", serial: 22, ca: true, ip: ccIPInherit, as: ccASInherit,
		sia: ccCaSIA("rsync://test/vchild/", ccChMft), crl: ccVicCRL, aia: vicURI})
	cCRL := ccCRL(t, vchild, chKey)
	cROA := ccSigned(t, vchild, chKey, "cc-vchild-roa", 50, oidCTROA, ccROAContent(64500, 10, 1, 5), ipBlocks(10, 1, 5), nil, "rsync://test/vchild/c.roa", ccChCRL, ccChURI)
	cMft := ccSigned(t, vchild, chKey, "cc-vchild-mft", 51, oidCTManifest, ccManifest(map[string][]byte{"c.crl": cCRL, "c.roa": cROA}), ccIPInherit, ccASInherit, ccChMft, ccChCRL, ccChURI)
	ccPut(t, cache, ccChURI, vchild.Raw)
	ccPut(t, cache, ccChMft, cMft)
	ccPut(t, cache, ccChCRL, cCRL)
	ccPut(t, cache, "rsync://test/vchild/c.roa", cROA)
	vMft := ccSigned(t, vic, vicKey, "cc-vic-mft", 21, oidCTManifest, ccManifest(map[string][]byte{"v.crl": vCRL, "v.roa": vROA, "vchild.cer": vchild.Raw}), ccIPInherit, ccASInherit, ccVicMft, ccVicCRL, ccVicURI)
	ccPut(t, cache, ccVicMft, vMft)
	ccPut(t, cache, ccVicCRL, vCRL)
	ccPut(t, cache, "rsync://test/victim/v.roa", vROA)

	// 공격자 CA 의 publication point : 자기 ROA 10.2.0.0/16 + 가짜
	aCRL := ccCRL(t, atk, atkKey)
	aROA := ccSigned(t, atk, atkKey, "cc-atk-roa", 30, oidCTROA, ccROAContent(64500, 10, 2), ipBlocks(10, 2), nil, "rsync://test/attacker/a.roa", ccAtkCRL, ccAtkURI)
	aFiles := map[string][]byte{"a.crl": aCRL, "a.roa": aROA}
	switch mode {
	case "fake", "fake3": // 피해 CA 의 공개키 / SIA, 발급자 = 공격자 (fake3 = 세 장 : 진짜 경로가 3 번째 뒤 = 색인으로 처리, ppshare.go)
		n := 1
		if mode == "fake3" {
			n = 3
		}
		for i := 0; i < n; i++ {
			fake := ccCert(t, &vicKey.PublicKey, atk, atkKey, ccSpec{cn: "cc-victim-fake", serial: int64(40 + i), ca: true, ip: ipBlocks(10, 2), as: as,
				sia: ccCaSIA("rsync://test/victim/", ccVicMft), crl: ccAtkCRL, aia: ccAtkURI}).Raw
			name := fmt.Sprintf("fake%d.cer", i)
			aFiles[name] = fake
			ccPut(t, cache, "rsync://test/attacker/"+name, fake)
		}
	case "copy": // 진짜 피해 CA 인증서 파일 그대로
		aFiles["fake.cer"] = vic.Raw
		ccPut(t, cache, ccFakeURI, vic.Raw)
	default:
		t.Fatal("mode ", mode)
	}
	aMft := ccSigned(t, atk, atkKey, "cc-atk-mft", 31, oidCTManifest, ccManifest(aFiles), ccIPInherit, ccASInherit, ccAtkMft, ccAtkCRL, ccAtkURI)
	ccPut(t, cache, ccAtkMft, aMft)
	ccPut(t, cache, ccAtkCRL, aCRL)
	ccPut(t, cache, "rsync://test/attacker/a.roa", aROA)

	spki, err := x509.MarshalPKIXPublicKey(&taKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tal{Name: "test", URIs: []string{ccTAURI}, SPKI: spki}
}

// ccRun : 한 번 검증해 VRP 와 거부 수를 돌려줌
func ccRun(t *testing.T, cache string, tl *tal, workers int, validDir string) (map[vrpKey]time.Time, *validator) {
	t.Helper()
	v := newValidator(cache, time.Now(), workers)
	v.ValidDir = validDir
	v.run([]*tal{tl})
	return v.vrps, v
}

func ccHas(vrps map[vrpKey]time.Time, prefix string, as uint32) bool {
	p := netip.MustParsePrefix(prefix)
	for k := range vrps {
		if k.Prefix == p && k.ASN == as {
			return true
		}
	}
	return false
}

func TestConfirmingCAs(t *testing.T) {
	for _, mode := range []string{"fake", "copy", "fake-deep", "copy-deep", "fake3", "fake3-deep"} {
		t.Run(mode, func(t *testing.T) {
			cache := t.TempDir()
			tl := ccBuild(t, cache, strings.TrimSuffix(mode, "-deep"), strings.HasSuffix(mode, "-deep"))
			for _, workers := range []int{1, 8} {
				validDir := ""
				if workers == 8 {
					validDir = t.TempDir() // 직전 정상본 폴더도 같이 (피해 CA 와 가짜가 같은 폴더 열쇠를 씀)
				}
				for i := 0; i < 20; i++ {
					vrps, v := ccRun(t, cache, tl, workers, validDir)
					if !ccHas(vrps, "10.1.0.0/16", 64500) {
						t.Fatalf("%s workers=%d 회차 %d : 피해자 VRP 가 없음 (VRP %d, 거부 %v)", mode, workers, i, len(vrps), v.count)
					}
					if !ccHas(vrps, "10.2.0.0/16", 64500) {
						t.Fatalf("%s workers=%d 회차 %d : 공격자 자기 VRP 가 없음 (시험 틀이 틀림)", mode, workers, i)
					}
					if !ccHas(vrps, "10.1.5.0/24", 64500) {
						t.Fatalf("%s workers=%d 회차 %d : 피해 CA 의 inherit 자식 CA VRP 가 없음 (거부 %v)", mode, workers, i, v.count)
					}
					if len(vrps) != 3 {
						t.Fatalf("%s : VRP %d 개, want 3 (%v)", mode, len(vrps), vrps)
					}
					if i == 0 {
						t.Logf("%s workers=%d : %s", mode, workers, fmt.Sprint(v.count))
					}
				}
			}
		})
	}
}

// ---- 부하 (가짜가 N 장 : 11-22 까지는 피해 CA 의 publication point 를 N+1 번 검증, 지금은 많아야 두 번 + 색인, ppshare.go) ----
// 평소 go test 에서는 건너뜀 : HAETAE_LOAD=1 go test -run TestConfirmingCAsLoad -v .

// ccBuildLoad : 피해 CA 에 ROA nROA 개, 공격자 manifest 에 가짜 자식 CA nFake 장 (모두 피해 CA 의 키 / SIA)
func ccBuildLoad(t *testing.T, cache string, nROA, nFake int) *tal {
	t.Helper()
	taKey, vicKey, atkKey, eeKey := testKey(t, "cc-ta"), testKey(t, "cc-vic"), testKey(t, "cc-atk"), testKey(t, "cc-load-ee")
	as := asIDs(64500)
	ta := ccCert(t, &taKey.PublicKey, nil, taKey, ccSpec{cn: "cc-ta", serial: 1, ca: true, ip: ipBlocks(10), as: as, sia: ccCaSIA("rsync://test/ta/", ccTAMft)})
	vic := ccCert(t, &vicKey.PublicKey, ta, taKey, ccSpec{cn: "cc-victim", serial: 2, ca: true, ip: ipBlocks(10, 1), as: as,
		sia: ccCaSIA("rsync://test/victim/", ccVicMft), crl: ccTACRL, aia: ccTAURI})
	atk := ccCert(t, &atkKey.PublicKey, ta, taKey, ccSpec{cn: "cc-attacker", serial: 3, ca: true, ip: ipBlocks(10, 2), as: as,
		sia: ccCaSIA("rsync://test/attacker/", ccAtkMft), crl: ccTACRL, aia: ccTAURI})
	if err := os.MkdirAll(filepath.Join(cache, "ta", "test"), 0755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cache, "ta", "test", "ta.cer"), ta.Raw, 0644)
	taCRL := ccCRL(t, ta, taKey)
	taMft := ccSigned(t, ta, taKey, "cc-ta-mft", 10, oidCTManifest,
		ccManifest(map[string][]byte{"ta.crl": taCRL, "victim.cer": vic.Raw, "attacker.cer": atk.Raw}), ccIPInherit, ccASInherit, ccTAMft, ccTACRL, ccTAURI)
	ccPut(t, cache, ccTAMft, taMft)
	ccPut(t, cache, ccTACRL, taCRL)
	ccPut(t, cache, ccVicURI, vic.Raw)
	ccPut(t, cache, ccAtkURI, atk.Raw)

	// 피해 CA : ROA nROA 개 (10.1.x.0/24, EE 키 하나를 같이 씀 = 만드는 시간만 줄임)
	vCRL := ccCRL(t, vic, vicKey)
	vFiles := map[string][]byte{"v.crl": vCRL}
	for i := 0; i < nROA; i++ {
		name := fmt.Sprintf("r%05d.roa", i)
		uri := "rsync://test/victim/" + name
		ee := ccCert(t, &eeKey.PublicKey, vic, vicKey, ccSpec{cn: name, serial: int64(1000 + i), ip: ipBlocks(10, 1, byte(i%256)), sia: ccEeSIA(uri), crl: ccVicCRL, aia: ccVicURI})
		roa := ccSignWith(t, ee, eeKey, oidCTROA, ccROAContent(int64(64500+i/256), 10, 1, byte(i%256)))
		vFiles[name] = roa
		ccPut(t, cache, uri, roa)
	}
	vMft := ccSigned(t, vic, vicKey, "cc-vic-mft", 21, oidCTManifest, ccManifest(vFiles), ccIPInherit, ccASInherit, ccVicMft, ccVicCRL, ccVicURI)
	ccPut(t, cache, ccVicMft, vMft)
	ccPut(t, cache, ccVicCRL, vCRL)

	// 공격자 : 가짜 nFake 장
	aCRL := ccCRL(t, atk, atkKey)
	aFiles := map[string][]byte{"a.crl": aCRL}
	for i := 0; i < nFake; i++ {
		name := fmt.Sprintf("f%05d.cer", i)
		fake := ccCert(t, &vicKey.PublicKey, atk, atkKey, ccSpec{cn: name, serial: int64(100000 + i), ca: true, ip: ipBlocks(10, 2), as: as,
			sia: ccCaSIA("rsync://test/victim/", ccVicMft), crl: ccAtkCRL, aia: ccAtkURI}).Raw
		aFiles[name] = fake
		ccPut(t, cache, "rsync://test/attacker/"+name, fake)
	}
	aMft := ccSigned(t, atk, atkKey, "cc-atk-mft", 31, oidCTManifest, ccManifest(aFiles), ccIPInherit, ccASInherit, ccAtkMft, ccAtkCRL, ccAtkURI)
	ccPut(t, cache, ccAtkMft, aMft)
	ccPut(t, cache, ccAtkCRL, aCRL)

	spki, err := x509.MarshalPKIXPublicKey(&taKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &tal{Name: "test", URIs: []string{ccTAURI}, SPKI: spki}
}

// ccSignWith : 이미 만든 EE 인증서 / 키로 CMS 서명 (ccSigned 의 뒤쪽 절반)
func ccSignWith(t *testing.T, eeCert *x509.Certificate, ee *rsa.PrivateKey, ct asn1.ObjectIdentifier, content []byte) []byte {
	t.Helper()
	md := sha256.Sum256(content)
	attrs := [][]byte{
		tlv(0x30, derOID(oidAttrCType), tlv(0x31, derOID(ct))),
		tlv(0x30, derOID(oidAttrDigest), tlv(0x31, tlv(0x04, md[:]))),
		tlv(0x30, derOID(oidAttrSignTime), tlv(0x31, tlv(0x17, []byte(time.Now().UTC().Format("060102150405Z"))))),
	}
	sort.Slice(attrs, func(i, j int) bool { return bytes.Compare(attrs[i], attrs[j]) < 0 })
	signed := tlv(0x31, attrs...)
	h := sha256.Sum256(signed)
	sig, err := rsa.SignPKCS1v15(rand.Reader, ee, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	signerInfo := tlv(0x30, derInt(3), tlv(0x80, ccSKI(&ee.PublicKey)), tlv(0x30, derOID(oidSHA256)),
		append([]byte{0xa0}, signed[1:]...), tlv(0x30, derOID(oidRSA), []byte{5, 0}), tlv(0x04, sig))
	sd := tlv(0x30, derInt(3), tlv(0x31, tlv(0x30, derOID(oidSHA256))),
		tlv(0x30, derOID(ct), tlv(0xa0, tlv(0x04, content))),
		tlv(0xa0, eeCert.Raw), tlv(0x31, signerInfo))
	return tlv(0x30, derOID(oidSignedData), tlv(0xa0, sd))
}

func TestConfirmingCAsLoad(t *testing.T) {
	if os.Getenv("HAETAE_LOAD") == "" {
		t.Skip("HAETAE_LOAD=1 일 때만 (부하 측정)")
	}
	const nROA = 2000
	for _, nFake := range []int{0, 1, 10, 100, 1000} {
		cache := t.TempDir()
		tl := ccBuildLoad(t, cache, nROA, nFake)
		for _, workers := range []int{1, 32} {
			start := time.Now()
			vrps, v := ccRun(t, cache, tl, workers, "")
			el := time.Since(start)
			if len(vrps) != nROA {
				t.Fatalf("VRP %d, want %d (%v)", len(vrps), nROA, v.count)
			}
			if r := v.count["roa rejected"]; r > nROA { // 전부 다시 처리하는 경로는 둘뿐이어야 함
				t.Fatalf("가짜 %d : roa 거부 %d, 많아야 %d", nFake, r, nROA)
			}
			t.Logf("ROA %d, 가짜 %4d, workers %2d : %8.2f 초, roa 거부 %6d, valid %d", nROA, nFake, workers, el.Seconds(), v.count["roa rejected"], v.count["roa valid"])
		}
	}
}
