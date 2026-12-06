// SPDX-License-Identifier: Apache-2.0

package main

// main.go : 옵션과 모드
//
//   haetae -parse <파일|폴더>   1 단계 : 객체 파일을 하나씩 파싱 / 검사, 실패 목록과 개수
//   haetae -validate -cache <캐시> -tal <TAL 폴더> -o <출력 폴더> [-P <epoch>]
//                                2 단계 : TAL 부터 검증 트리, VRP / ASPA / 라우터 키 / 전체 객체 목록
//   haetae -rsc <x.sig> [-cache <캐시> -tal <TAL 폴더> [-P <epoch>]] [파일 ...]
//                                RSC (RFC 9323) 하나 확인 + 나열한 파일의 해시 확인 (rsc.go)
//   haetae -slurm-check <파일>   SLURM 파일 검사만 (slurm.go)
//   haetae -rtr-stdio <주소>     표준 입출력 <-> RTR (sshd 의 rpki-rtr subsystem 에서 실행, rtr_auth.go)
//   haetae [-c 설정] [-t] [옵션] 4 단계 : 상주 (수집 + 검증 주기, RTR, HTTP API). -t = 한 번 돌고 끝
//                                설정 파일 = config.go (/etc/haetae/haetae.conf, 명령줄이 우선)

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
)

// version : 해태 판 (상태 API, RRDP User-Agent, /metrics build_info, 공개 저장소 태그 v<판>). 판을 올릴 때 여기 한 곳만 고침.
// 공개 (태그) 사이에는 다음 판 + "-dev" (11-02 사용자 : 0.2.0 공개 뒤 0.3.0-dev). 태그 때 -dev 를 뗌
const version = "0.5.0"

// 상주 모드 폴더 기본값 (10-31, 운영 = 전용 계정 haetae). 개발 때는 -cache data/cache -o data/out -state data/state 처럼 직접 줌.
// -validate 는 기본값을 쓰지 않음 (-cache / -o 필수) : 시험 검증이 운영 캐시를 건드리지 않게
const (
	defCache = "/var/lib/haetae/cache"
	defOut   = "/var/lib/haetae/out"
	defState = "/var/lib/haetae/state"
)

// options : 명령줄 옵션 (설정 파일 config.go 도 같은 이름으로 채움)
type options struct {
	parse, rscFile, failOut, cacheDir, talDir, outDir, slurmCheck                      *string
	constraints, ccrMode, ccrDir                                                       *string
	ccrKeep                                                                            *time.Duration
	workers, fetchJobs, rtrMaxConns, rtrMaxPerIP, rtrTrustedMax                        *int
	validate, fetch, noRsync, once                                                     *bool
	evalTime                                                                           *int64
	stateDir, slurmPath, rtrAddr, rtrAllow, rtrTrusted, rtrAuth                        *string
	rtrTLS, rtrTLSCert, rtrTLSKey, rtrTLSCA, rtrStdio, httpAddr, httpAllow, httpPublic *string
	rtrRefresh, rtrRetry, rtrExpire                                                    *uint
	interval, deltaFull, maxStartAge, staleWarn, staleClose, fetchDeadline             *time.Duration
	jsonExt, holdDrop, strict                                                          *bool
	dropWarn                                                                           *float64
	config                                                                             *string
	resume                                                                             *string
	handoverCheck                                                                      *bool
}

// defineFlags : 옵션 정의 (main 과 시험이 같이 씀)
func defineFlags(f *flag.FlagSet) *options {
	o := &options{}
	o.parse = f.String("parse", "", "파일 또는 폴더의 객체를 파싱만 함 (1 단계 시험)")
	o.rscFile = f.String("rsc", "", "RSC (.sig) 하나 확인, 뒤에 확인할 파일들 (-cache 를 주면 체인까지)")
	o.slurmCheck = f.String("slurm-check", "", "SLURM 파일 하나를 검사만 하고 끝 (오류면 종료 코드 1, 상주 중인 해태에는 영향 없음)")
	o.workers = f.Int("j", runtime.NumCPU(), "동시 작업 수")
	o.failOut = f.String("fail", "", "실패 목록을 쓸 파일 (경로<TAB>이유)")
	o.validate = f.Bool("validate", false, "검증 트리 (2 단계 시험)")
	o.cacheDir = f.String("cache", "", "캐시 폴더 (rsync URI 모양 파일 트리, ta/<TAL>/ 에 TA 인증서). 상주 기본 "+defCache)
	o.talDir = f.String("tal", "", "TAL 폴더 (*.tal). 빈 값 = 실행 파일 안의 TAL (저장소 tals/, 5 RIR)")
	o.outDir = f.String("o", "", "출력 폴더. 상주 기본 "+defOut)
	o.evalTime = f.Int64("P", 0, "검증 시각 (unix 초, 0 = 지금). rpki-client -P 와 같음")
	o.fetch = f.Bool("fetch", false, "-validate 전에 저장소에서 받음 (RRDP / rsync, -cache 는 이 RP 의 캐시)")
	o.fetchJobs = f.Int("fetch-j", 32, "동시 수집 저장소 수")
	o.fetchDeadline = f.Duration("fetch-deadline", 20*time.Minute, "상주 회차의 수집 기한 : 지나면 남은 저장소는 직전 데이터로 (0 = 없음, 그 밖 5m 이상)")
	o.noRsync = f.Bool("norsync", false, "rsync 대체 안 함")

	// 상주 모드
	o.config = f.String("c", "", "설정 파일 (상주 모드만). 빈 값 = "+defConfig+" 가 있으면 그것. 명령줄 옵션이 설정 파일보다 우선")
	o.once = f.Bool("t", false, "상주 모드를 한 회차만 (시험)")
	o.stateDir = f.String("state", defState, "상태 폴더 (잠금, session / serial, delta, 이력)")
	o.slurmPath = f.String("slurm", "", "SLURM 파일 (RFC 8416)")
	o.constraints = f.String("constraints", "", "TA constraints 폴더 (<TAL 이름>.constraints, draft-ietf-sidrops-constraining-rpki-trust-anchors). 빈 값 = 끔")
	o.ccrMode = f.String("ccr", "off", "CCR 출력 rpki.ccr (draft-ietf-sidrops-rpki-ccr) : off | latest (최근 1 개) | daily | hourly | cycle (보관). -validate 는 off 아니면 rpki.ccr 하나")
	o.ccrKeep = f.Duration("ccr-keep", 7*24*time.Hour, "CCR 보관 기간 (daily / hourly / cycle, 0 = 지우지 않음)")
	o.ccrDir = f.String("ccr-dir", "", "CCR 보관 폴더. 빈 값 = <출력 폴더>/ccr")
	o.interval = f.Duration("interval", 10*time.Minute, "수집 + 검증 주기")
	o.rtrAddr = f.String("rtr", ":3323", "RTR 주소 (빈 값 = 안 엶)")
	o.rtrAllow = f.String("rtr-allow", "127.0.0.1,::1", "RTR 허용 주소 / 대역 (쉼표)")
	o.rtrAuth = f.String("rtr-auth", "", "RTR TCP-MD5 / TCP-AO 키 파일 (줄마다 <주소> md5 <키> | <주소> ao <알고리즘> <sendid> <recvid> <키>)")
	o.rtrMaxConns = f.Int("rtr-max-conns", 256, "RTR 동시 연결 상한 (0 = 없음)")
	o.rtrMaxPerIP = f.Int("rtr-max-per-ip", 4, "주소 하나 (IPv6 는 /64) 의 RTR 동시 연결 상한 (0 = 없음)")
	o.rtrTrusted = f.String("rtr-trusted", "", "운영 라우터 대역 (쉼표) : 늘 허용, 주소당 / 공개 쪽 상한 대신 -rtr-trusted-max-conns 만")
	o.rtrTrustedMax = f.Int("rtr-trusted-max-conns", 20000, "-rtr-trusted 대역의 RTR 동시 연결 상한 (0 = 없음)")
	o.rtrRefresh = f.Uint("rtr-refresh", 600, "RTR refresh (초, 1~86400) : 라우터가 Notify 없이도 묻는 간격 (v1 / v2)")
	o.rtrRetry = f.Uint("rtr-retry", 300, "RTR retry (초, 1~7200) : 끊겼을 때 라우터가 다시 붙는 간격")
	o.rtrExpire = f.Uint("rtr-expire", 7200, "RTR expire (초, 600~172800, refresh / retry 보다 커야 함) : 이 시간 못 받으면 라우터가 VRP 를 버림")
	o.rtrTLS = f.String("rtr-tls", "", "RTR over TLS 주소 (빈 값 = 안 엶, 예 :3324)")
	o.rtrTLSCert = f.String("rtr-tls-cert", "", "RTR TLS 서버 인증서 (PEM)")
	o.rtrTLSKey = f.String("rtr-tls-key", "", "RTR TLS 서버 키 (PEM)")
	o.rtrTLSCA = f.String("rtr-tls-ca", "", "라우터 인증서를 확인할 CA (PEM, 주면 라우터 인증서 필수)")
	o.rtrStdio = f.String("rtr-stdio", "", "표준 입출력을 이 RTR 주소로 이음 (sshd rpki-rtr subsystem 용, 예 127.0.0.1:3323)")
	o.httpAddr = f.String("http", "127.0.0.1:8323", "HTTP API 주소, 여러 개는 쉼표 (빈 값 = 안 엶, 예 127.0.0.1:8323,0.0.0.0:5002)")
	o.httpAllow = f.String("http-allow", "127.0.0.1,::1", "HTTP API 허용 주소 / 대역 (쉼표, 모든 -http 주소에 적용, 밖이면 403)")
	o.httpPublic = f.String("http-public", "", "HTTP API 공개 쪽 주소 / 대역 (조회 경로만, 상태는 내부 정보 뺀 판, -http-allow 가 우선). 빈 값 = 없음")
	o.jsonExt = f.Bool("jsonext", false, "HTTP /jsonext 엶 (Routinator 모양, 약 470 MB, 부를 때마다 약 5 초 계산. 차이 조사 때만)")
	o.deltaFull = f.Duration("delta-full-interval", time.Minute, "/json-delta 전체 (reset) 를 받는 쪽 주소마다 이 간격에 한 번, 그 안이면 429 (0 = 제한 없음)")
	o.maxStartAge = f.Duration("max-start-age", 2*time.Hour, "시작 때 직전 VRP 를 쓸 최대 나이")
	o.staleWarn = f.Duration("stale-warn", time.Hour, "집합 (검증 시각) 이 이보다 오래되면 경고 로그 / 상태 stale / healthz 503 (0 = 안 봄)")
	o.staleClose = f.Duration("stale-close", 0, "집합이 이보다 오래되면 RTR 을 닫음 = 라우터가 다른 RP 로 (0 = 끔, 쓰면 30m 이상)")
	o.dropWarn = f.Float64("drop-warn", 0.1, "VRP 가 이 비율 넘게 줄면 경고")
	o.holdDrop = f.Bool("hold-drop", false, "VRP 급감이면 반영 보류 (D1 보류 옵션)")
	o.strict = f.Bool("strict", false, "인증서 이름 형식 (RFC 6487 4.4 : CN / serialNumber = PrintableString, 다른 속성 없음) 을 어기면 거부 = Routinator 기본 (strict) 과 같게. 끄면 경고만")
	// 판 올리기 (handover.go) : 사람이 쓰는 옵션 아님. 옛 프로세스가 새 실행 파일을 부를 때
	o.resume = f.String("resume", "", "(판 올리기 안에서만) 옛 프로세스가 넘긴 상태 파일로 이어 시작")
	o.handoverCheck = f.Bool("handover-check", false, "(판 올리기 안에서만) 설정 / TAL 을 확인하고 상태 형식 판을 찍음")
	return o
}

// splitList : "a, b,c" -> [a b c] (빈 것 뺌)
func splitList(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func main() {
	o := defineFlags(flag.CommandLine)
	flag.Parse()

	strictNames.Store(*o.strict) // 상주 모드는 설정 파일을 읽은 뒤 runDaemon 이 다시 정함
	switch {
	case *o.parse != "":
		os.Exit(runParse(*o.parse, *o.workers, *o.failOut))
	case *o.rtrStdio != "":
		os.Exit(runRTRStdio(*o.rtrStdio))
	case *o.slurmCheck != "":
		os.Exit(runSLURMCheck(*o.slurmCheck))
	case *o.rscFile != "":
		os.Exit(runRSC(*o.rscFile, flag.Args(), *o.cacheDir, *o.talDir, *o.evalTime, *o.workers))
	case *o.validate:
		os.Exit(runValidate(*o.cacheDir, *o.talDir, *o.constraints, *o.ccrMode, *o.outDir, *o.evalTime, *o.workers, *o.fetch, *o.fetchJobs, *o.noRsync))
	default:
		// 상주 : 설정 파일 (있으면) -> 명령줄에 없는 옵션만 채움
		path, applied, err := loadConfig(*o.config, flag.CommandLine)
		if err != nil {
			fmt.Fprintln(os.Stderr, "설정:", err)
			os.Exit(2)
		}
		if path != "" {
			log.Printf("설정 %s : %s", path, strings.Join(applied, " "))
		}
		cfg, err := buildDaemonConfig(o)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		cfg.ConfPath = path
		cfg.Reload = func() (daemonConfig, string, error) { return reloadConfig(path) }
		if *o.handoverCheck {
			os.Exit(handoverCheck(cfg))
		}
		os.Exit(runDaemon(cfg, *o.once, *o.resume))
	}
}

// buildDaemonConfig : 옵션 값 -> 상주 설정 (시작 / reload 가 같이 씀)
func buildDaemonConfig(o *options) (daemonConfig, error) {
	if *o.cacheDir == "" {
		*o.cacheDir = defCache
	}
	if *o.outDir == "" {
		*o.outDir = defOut
	}
	if err := checkRTRTimers(*o.rtrRefresh, *o.rtrRetry, *o.rtrExpire); err != nil {
		return daemonConfig{}, err
	}
	if err := checkLimits(*o.workers, *o.fetchJobs, *o.interval, *o.dropWarn, *o.deltaFull, *o.maxStartAge); err != nil {
		return daemonConfig{}, err
	}
	if *o.rtrMaxConns < 0 || *o.rtrMaxPerIP < 0 || *o.rtrMaxConns > 100000 || *o.rtrMaxPerIP > 1000 {
		return daemonConfig{}, fmt.Errorf("rtr-max-conns %d (0~100000) / rtr-max-per-ip %d (0~1000)", *o.rtrMaxConns, *o.rtrMaxPerIP)
	}
	if *o.fetchDeadline < 0 || (*o.fetchDeadline > 0 && *o.fetchDeadline < 5*time.Minute) {
		return daemonConfig{}, fmt.Errorf("fetch-deadline %s : 0 (없음) 또는 5m 이상 (저장소 하나 제한 5 분)", *o.fetchDeadline)
	}
	if *o.rtrTrustedMax < 0 || *o.rtrTrustedMax > 100000 {
		return daemonConfig{}, fmt.Errorf("rtr-trusted-max-conns %d (0~100000)", *o.rtrTrustedMax)
	}
	if !validCCRMode(*o.ccrMode) || *o.ccrKeep < 0 {
		return daemonConfig{}, fmt.Errorf("ccr %q / ccr-keep %s : off | latest | daily | hourly | cycle, 보관 기간 0 이상", *o.ccrMode, *o.ccrKeep)
	}
	if *o.staleWarn < 0 || *o.staleClose < 0 || (*o.staleClose > 0 && *o.staleClose < 30*time.Minute) {
		return daemonConfig{}, fmt.Errorf("stale-warn %s / stale-close %s : 0 이상, stale-close 는 0 (끔) 또는 30m 이상", *o.staleWarn, *o.staleClose)
	}
	return daemonConfig{
		CacheDir: *o.cacheDir, TALDir: *o.talDir, Constraints: *o.constraints, OutDir: *o.outDir, StateDir: *o.stateDir, SLURM: *o.slurmPath,
		Interval: *o.interval, Workers: *o.workers, FetchJobs: *o.fetchJobs, NoRsync: *o.noRsync, FetchDeadline: *o.fetchDeadline,
		RTRAddr: *o.rtrAddr, RTRAllow: splitList(*o.rtrAllow), RTRTrusted: splitList(*o.rtrTrusted), RTRAuth: *o.rtrAuth,
		RTRRefresh: uint32(*o.rtrRefresh), RTRRetry: uint32(*o.rtrRetry), RTRExpire: uint32(*o.rtrExpire),
		RTRMaxConns: *o.rtrMaxConns, RTRMaxPerIP: *o.rtrMaxPerIP, RTRTrustedMax: *o.rtrTrustedMax,
		RTRTLSAddr: *o.rtrTLS, RTRTLSCert: *o.rtrTLSCert, RTRTLSKey: *o.rtrTLSKey, RTRTLSCA: *o.rtrTLSCA,
		HTTPAddr: *o.httpAddr, HTTPAllow: splitList(*o.httpAllow), HTTPPublic: splitList(*o.httpPublic), JSONExt: *o.jsonExt, DeltaFullInterval: *o.deltaFull,
		MaxStartAge: *o.maxStartAge, DropWarn: *o.dropWarn, HoldOnDrop: *o.holdDrop, StaleWarn: *o.staleWarn, StaleClose: *o.staleClose,
		CCRMode: *o.ccrMode, CCRKeep: *o.ccrKeep, CCRDir: *o.ccrDir, Strict: *o.strict,
	}, nil
}

// reloadConfig : systemctl reload 때. 시작 때의 명령줄 (os.Args) 을 새로 읽고, 시작 때 읽은 설정 파일을 다시 읽음
// (명령줄이 여전히 우선). 시작 때 설정 파일이 있었는데 지금 없으면 오류 = 지금 값 유지 (파일을 지워서 기본값으로 돌아가는 사고 방지)
func reloadConfig(startPath string) (daemonConfig, string, error) {
	f := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	f.SetOutput(io.Discard)
	o := defineFlags(f)
	if err := f.Parse(os.Args[1:]); err != nil {
		return daemonConfig{}, "", err
	}
	path := *o.config
	if path == "" {
		path = startPath // 시작 때 기본 파일을 읽었으면 그 파일 (없어졌으면 loadConfig 가 오류)
	}
	path, _, err := loadConfig(path, f)
	if err != nil {
		return daemonConfig{}, "", err
	}
	cfg, err := buildDaemonConfig(o)
	return cfg, path, err
}

// checkLimits : 상주 설정 값의 범위 (0 이면 회차가 끝나지 않고, 음수는 panic -> 시작 / reload 때 거부)
func checkLimits(workers, jobs int, interval time.Duration, dropWarn float64, deltaFull, maxStartAge time.Duration) error {
	switch {
	case workers < 1 || workers > 1024:
		return fmt.Errorf("j (validation.workers) %d : 1~1024", workers)
	case jobs < 1 || jobs > 1024:
		return fmt.Errorf("fetch-j (fetch.jobs) %d : 1~1024", jobs)
	case interval < time.Minute:
		return fmt.Errorf("interval %s : 1m 이상", interval)
	case dropWarn < 0 || dropWarn > 1:
		return fmt.Errorf("drop-warn %g : 0~1", dropWarn)
	case deltaFull < 0:
		return fmt.Errorf("delta-full-interval %s : 0 이상", deltaFull)
	case maxStartAge < 0:
		return fmt.Errorf("max-start-age %s : 0 이상", maxStartAge)
	}
	return nil
}

// checkRTRTimers : RFC 8210 6 장의 범위 (expire 는 refresh / retry 보다 커야 함)
func checkRTRTimers(refresh, retry, expire uint) error {
	switch {
	case refresh < 1 || refresh > 86400:
		return fmt.Errorf("rtr-refresh %d : 1~86400", refresh)
	case retry < 1 || retry > 7200:
		return fmt.Errorf("rtr-retry %d : 1~7200", retry)
	case expire < 600 || expire > 172800:
		return fmt.Errorf("rtr-expire %d : 600~172800", expire)
	case expire <= refresh || expire <= retry:
		return fmt.Errorf("rtr-expire %d 는 refresh %d / retry %d 보다 커야 함", expire, refresh, retry)
	}
	return nil
}

// runValidate : 2 단계 오프라인 검증
func runValidate(cacheDir, talDir, consDir, ccrMode, outDir string, evalTime int64, workers int, fetch bool, fetchJobs int, noRsync bool) int {
	if cacheDir == "" || outDir == "" {
		fmt.Fprintln(os.Stderr, "-validate 에는 -cache 와 -o 가 필요")
		return 2
	}
	started := time.Now()
	now := started
	if evalTime != 0 {
		now = time.Unix(evalTime, 0)
	}

	tals, source, err := loadTALs(talDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "TAL:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "TAL (%s): %s\n", source, talSummary(tals))

	if !validCCRMode(ccrMode) {
		fmt.Fprintf(os.Stderr, "-ccr %q : off | latest | daily | hourly | cycle\n", ccrMode)
		return 1
	}
	v := newValidator(cacheDir, now, workers)
	v.CCR = ccrMode != "off"
	if err := v.useConstraints(consDir, tals); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if consDir != "" {
		fmt.Fprintf(os.Stderr, "constraints (%s): %s\n", consDir, constraintsSummary(v.Constraints))
	}
	if fetch {
		f, err := newFetcher(cacheDir, fetchJobs)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		f.NoRsync = noRsync
		v.Fetch = f
	}
	v.run(tals)
	if v.Fetch != nil {
		writeRepoStatus(outDir, v.Fetch)
	}
	if err := v.writeOutputs(outDir, started); err != nil {
		fmt.Fprintln(os.Stderr, "출력:", err)
		return 1
	}
	b, _ := os.ReadFile(filepath.Join(outDir, "summary.txt"))
	os.Stdout.Write(b)
	return 0
}

// writeRepoStatus : 저장소별 수집 결과 (repos.json) + 화면 요약
func writeRepoStatus(outDir string, f *fetcher) {
	st := f.statuses()
	cnt := map[string]int{}
	for _, s := range st {
		cnt[s.Type+" "+s.Result]++
	}
	os.MkdirAll(outDir, 0755)
	b, _ := json.MarshalIndent(st, "", " ")
	os.WriteFile(filepath.Join(outDir, "repos.json"), b, 0644)
	fmt.Printf("repos %v, downloaded %d MB, rsync runs %d\n", cnt, f.bytes.Load()>>20, f.rsyncs.Load())
}

// parseResult : 파일 하나의 결과
type parseResult struct {
	Path string
	Type string // 확장자 (cer, roa, ...)
	Kind string // 성공 시 세부 종류 (CA, router 등)
	Err  error
}

// parseFile : 파일 하나 파싱. panic 은 그 파일만 실패 (입력은 믿을 수 없는 저장소)
func parseFile(path string) (r parseResult) {
	r.Path = path
	r.Type = strings.TrimPrefix(filepath.Ext(path), ".")
	defer func() {
		if p := recover(); p != nil {
			r.Err = fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
	}()

	st, err := os.Stat(path)
	if err != nil {
		r.Err = err
		return
	}
	if st.Size() > maxObjectSize {
		r.Err = fmt.Errorf("file too large (%d)", st.Size())
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		r.Err = err
		return
	}

	switch r.Type {
	case "cer":
		c, err := parseCert(b, false)
		if err != nil {
			r.Err = err
			return
		}
		r.Kind = c.Kind.String()
		if c.SelfSigned && c.Kind == kindCA {
			r.Kind = "TA"
		}
		if c.Kind == kindRouter {
			_, r.Err = c.routerKeys()
		}
	case "crl":
		_, r.Err = parseCRL(b)
		r.Kind = "ok"
	case "mft":
		_, r.Err = parseManifest(b)
		r.Kind = "ok"
	case "roa":
		_, r.Err = parseROA(b)
		r.Kind = "ok"
	case "asa":
		_, r.Err = parseASPA(b)
		r.Kind = "ok"
	case "gbr":
		_, r.Err = parseGBR(b)
		r.Kind = "ok"
	case "spl":
		_, r.Err = parseSPL(b)
		r.Kind = "ok"
	case "tak":
		_, r.Err = parseTAK(b)
		r.Kind = "ok"
	case "sig":
		_, r.Err = parseRSC(b)
		r.Kind = "ok"
	default:
		r.Kind = "unknown" // 표준 아닌 확장자 (사설 / 시험 객체) : 오류 아님
	}
	return
}

// runParse : 폴더를 돌며 객체 파일을 동시에 파싱, 종류별 개수와 실패 목록
func runParse(root string, workers int, failOut string) int {
	paths := make(chan string, 1024)
	results := make(chan parseResult, 1024)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range paths {
				results <- parseFile(p)
			}
		}()
	}

	// 폴더 순회 : 일반 파일만, 숨김 폴더 (.rrdp, .rsync 상태 등) 는 건너뜀
	go func() {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				fmt.Fprintln(os.Stderr, "walk:", err)
				return nil
			}
			if d.IsDir() {
				if p != root && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				paths <- p
			}
			return nil
		})
		close(paths)
		wg.Wait()
		close(results)
	}()

	ok := map[string]int{}   // "cer/CA" 같은 키
	fail := map[string]int{} // 확장자별 실패 수
	var fails []parseResult
	for r := range results {
		if r.Err != nil {
			fail[r.Type]++
			fails = append(fails, r)
			continue
		}
		ok[r.Type+"/"+r.Kind]++
	}

	// 화면 : 종류별 성공 / 실패 개수
	var keys []string
	for k := range ok {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("# 성공")
	for _, k := range keys {
		fmt.Printf("  %-14s %8d\n", k, ok[k])
	}
	keys = keys[:0]
	for k := range fail {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Println("# 실패")
	for _, k := range keys {
		fmt.Printf("  %-14s %8d\n", k, fail[k])
	}

	// 실패 이유별 개수 (이유 문자열 앞부분으로 묶음)
	reasons := map[string]int{}
	for _, f := range fails {
		reasons[f.Type+": "+shortReason(f.Err)]++
	}
	keys = keys[:0]
	for k := range reasons {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return reasons[keys[i]] > reasons[keys[j]] })
	fmt.Println("# 실패 이유")
	for _, k := range keys {
		fmt.Printf("  %6d  %s\n", reasons[k], k)
	}

	if failOut != "" {
		sort.Slice(fails, func(i, j int) bool { return fails[i].Path < fails[j].Path })
		var sb strings.Builder
		for _, f := range fails {
			fmt.Fprintf(&sb, "%s\t%s\n", f.Path, strings.ReplaceAll(f.Err.Error(), "\n", " | "))
		}
		if err := os.WriteFile(failOut, []byte(sb.String()), 0644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	return 0
}

// shortReason : 묶어 세기 위한 이유 (숫자 / 따옴표 안 값이 달라도 같은 이유로)
func shortReason(err error) string {
	s := err.Error()
	if i := strings.IndexAny(s, "\"0123456789"); i > 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return strings.TrimSpace(s)
}
