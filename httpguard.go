// SPDX-License-Identifier: Apache-2.0

package main

// httpguard.go : RRDP 를 받는 동안의 두 가지 방어 (12-15, 논문 부록의 기존 공격 목록 점검)
//
//  1. 느린 응답 (CVE-2021-43173 / CVE-2021-3909 = 바이트를 조금씩 흘려 연결을 붙잡음) :
//     전에는 저장소당 5 분 (fetcher.Timeout) 만 있어 1 바이트씩 보내는 저장소가 동시 처리 자리를 5 분씩 잡았음.
//     이제 RateWindow (60 초) 마다 받은 양이 MinRate (1 kB/s) x RateWindow 보다 적으면 끊음.
//     아무것도 안 보내는 경우도 잡으려고 읽기와 따로 감시 goroutine 이 셈 (읽기는 네트워크에서 멈춰 있을 수 있음).
//     끊기 = 요청 context 취소 (본문 Close 는 다른 goroutine 의 멈춘 Read 를 풀지 못함, 시험으로 확인)
//     끊긴 저장소는 실패로 셈 = 다음 회차부터 backoff (repoDone)
//  2. gzip 폭탄 (CVE-2021-43174 / CVE-2021-3912) : 전에는 Go 가 gzip 을 저절로 풀고 크기 상한 (snapshot 4 GB) 은
//     푼 뒤에 걸려, 압축된 몇 MB 로 임시 파일 4 GB 를 쓰게 할 수 있었음. 이제 저절로 풀기를 끄고 (newHTTPClient)
//     직접 풀면서 푼 크기가 받은 크기의 maxGzipRatio 배를 넘으면 끊음. RRDP (base64 XML) 의 실제 압축률은 몇 배 정도

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

const (
	maxGzipRatio = 50      // 푼 크기 / 받은 크기 상한
	gzipRatioMin = 1 << 20 // 이보다 작게 풀었으면 비율을 보지 않음 (작은 파일은 비율이 튈 수 있음)
)

var errTooSlow = errors.New("transfer too slow")

// countReader : 읽은 바이트 수를 셈 (감시 goroutine 이 읽으므로 atomic)
type countReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// watchSlow : window 마다 c 가 읽은 양이 minRate x window 보다 적으면 cancel (요청 context, 멈춰 있던 Read 가 오류로 풀림).
// 돌려주는 stop 은 받기를 마친 뒤 부르고, 그 값이 true 면 느려서 끊은 것. minRate 나 window 가 0 이면 감시 안 함
func watchSlow(cancel func(), c *countReader, minRate int64, window time.Duration) (stop func() bool) {
	if minRate <= 0 || window <= 0 {
		return func() bool { return false }
	}
	done := make(chan struct{})
	var slow atomic.Bool
	go func() {
		t := time.NewTicker(window)
		defer t.Stop()
		last := int64(0)
		for {
			select {
			case <-done:
				return
			case <-t.C:
				n := c.n.Load()
				if n-last < minRate*window.Milliseconds()/1000 {
					slow.Store(true)
					cancel()
					return
				}
				last = n
			}
		}
	}()
	return func() bool {
		close(done)
		return slow.Load()
	}
}

// gzipGuard : gzip 을 풀면서 푼 크기 / 받은 크기 (raw 가 센 것) 를 확인
type gzipGuard struct {
	gz  *gzip.Reader
	raw *countReader
	out int64
}

func newGzipGuard(raw *countReader) (*gzipGuard, error) {
	gz, err := gzip.NewReader(raw)
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	return &gzipGuard{gz: gz, raw: raw}, nil
}

func (g *gzipGuard) Read(p []byte) (int, error) {
	n, err := g.gz.Read(p)
	g.out += int64(n)
	if in := g.raw.n.Load(); g.out > gzipRatioMin && g.out > maxGzipRatio*in {
		return n, fmt.Errorf("gzip ratio over %d (%d bytes from %d)", maxGzipRatio, g.out, in)
	}
	return n, err
}
