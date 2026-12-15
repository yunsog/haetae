// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// guardFetcher : 시험 서버 하나에 붙은 fetcher (감시 창은 짧게)
func guardFetcher(t *testing.T, h http.HandlerFunc) (*fetcher, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	f, err := newFetcher(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	f.Logf, f.client = nil, srv.Client()
	f.MinRate, f.RateWindow = 1000, 300*time.Millisecond
	return f, srv.URL + "/x.xml"
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// 조금씩 흘림 (100 ms 마다 10 바이트 = 100 B/s) : 첫 감시 창에서 끊김
func TestHTTPGuardSlowDrip(t *testing.T) {
	f, u := guardFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 50; i++ {
			if _, err := w.Write([]byte("0123456789")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	})
	start := time.Now()
	_, err := f.httpGet(context.Background(), u, 1<<20, "")
	if !errors.Is(err, errTooSlow) || !isNetError(err) {
		t.Fatalf("err = %v, want errTooSlow (netError)", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("끊기까지 %s (감시 창 300 ms)", el)
	}
}

// 헤더만 보내고 멈춤 : Read 가 네트워크에서 멈춰 있어도 감시가 본문을 닫아 풂
func TestHTTPGuardStall(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	f, u := guardFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	})
	start := time.Now()
	_, err := f.httpGet(context.Background(), u, 1<<20, "")
	if !errors.Is(err, errTooSlow) {
		t.Fatalf("err = %v, want errTooSlow", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("끊기까지 %s", el)
	}
}

// gzip 폭탄 (0 바이트 64 MB 를 압축 = 약 64 KB) : 비율 상한에서 끊기고 임시 파일이 남지 않음
func TestHTTPGuardGzipBomb(t *testing.T) {
	bomb := gzipBytes(t, make([]byte, 64<<20))
	f, u := guardFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "gzip" {
			t.Errorf("Accept-Encoding = %q", r.Header.Get("Accept-Encoding"))
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(bomb)
	})
	_, err := f.httpGet(context.Background(), u, 4<<30, "")
	if err == nil || !strings.Contains(err.Error(), "gzip ratio") {
		t.Fatalf("err = %v, want gzip ratio", err)
	}
	if left, _ := os.ReadDir(f.tmpDir); len(left) != 0 {
		t.Fatalf("임시 파일이 남음 : %d", len(left))
	}
}

// 보통 gzip 응답 : 풀어서 저장, 해시는 푼 내용으로
func TestHTTPGuardGzipNormal(t *testing.T) {
	body := []byte(strings.Repeat("<publish uri=\"rsync://h/a.roa\">MIIB</publish>\n", 1000))
	sum := sha256.Sum256(body)
	gz := gzipBytes(t, body)
	f, u := guardFetcher(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(gz)
	})
	p, err := f.httpGet(context.Background(), u, 1<<20, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(p)
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, body) {
		t.Fatalf("내용이 다름 (%d / %d 바이트)", len(got), len(body))
	}
}
