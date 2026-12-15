package main

// withdrawlog.go : 한 회차에 VRP 가 한꺼번에 빠졌을 때 어느 publication point 에서 빠졌는지 로그로 남김
// (12-08 : 02:17 회차에 ARIN VRP 696 개가 빠졌다 다음 회차에 돌아왔는데, 이력에는 합계만 있어 원인을 못 찾음)

import (
	"fmt"
	"sort"
	"strings"
)

// withdrawLogMin : 이 수 이상 빠진 회차만 설명 (평소 한 회차는 수십 개)
const withdrawLogMin = 100

// withdrawTop : 로그에 남길 publication point 수
const withdrawTop = 5

// ppDir : 객체 URI 에서 파일 이름을 뺀 publication point 폴더 (끝에 /)
func ppDir(uri string) string {
	i := strings.LastIndexByte(uri, '/')
	return uri[:i+1]
}

// explainWithdrawn : 빠진 VRP 를 옛 결과 (old) 의 출처 ROA 로 찾아 publication point 별로 세고,
// 많은 순 withdrawTop 개를 "폴더 개수 (새 결과의 manifest 상태)" 로 돌려줌. tas = TA 이름 (VRP 열쇠에 TA 가 들어 있어 하나씩 시도)
func explainWithdrawn(old, nw *queryView, wdr []rtrVRP, tas []string) string {
	if old == nil || len(wdr) < withdrawLogMin {
		return ""
	}
	per := map[string]int{}
	unknown := 0
	for _, w := range wdr {
		dir := ""
		for _, ta := range tas {
			k := vrpKey{ASN: w.ASN, Prefix: w.Prefix, MaxLength: int(w.MaxLength), TA: ta}
			if s := old.VRPSrc[k]; len(s) > 0 {
				dir = ppDir(s[0].URI)
				break
			}
		}
		if dir == "" {
			unknown++ // SLURM 으로 더한 VRP 등
			continue
		}
		per[dir]++
	}
	dirs := make([]string, 0, len(per))
	for d := range per {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool {
		if per[dirs[i]] != per[dirs[j]] {
			return per[dirs[i]] > per[dirs[j]]
		}
		return dirs[i] < dirs[j]
	})
	if len(dirs) > withdrawTop {
		dirs = dirs[:withdrawTop]
	}
	var b strings.Builder
	for _, d := range dirs {
		fmt.Fprintf(&b, "\n  %6d  %s  [%s]", per[d], d, mftState(nw, d))
	}
	if unknown > 0 {
		fmt.Fprintf(&b, "\n  %6d  (출처 모름)", unknown)
	}
	return b.String()
}

// mftState : 새 결과에서 그 폴더의 manifest 상태. 거부면 이유, 객체가 아예 없으면 "not in this run", 정상이면 "mft valid"
func mftState(q *queryView, dir string) string {
	if q == nil {
		return "no view"
	}
	objs := q.Objects // URI 순 (sortObjects)
	i := sort.Search(len(objs), func(i int) bool { return objs[i].URI >= dir })
	state := "not in this run"
	for ; i < len(objs) && strings.HasPrefix(objs[i].URI, dir); i++ {
		o := &objs[i]
		if o.Type != "mft" {
			continue
		}
		if o.Status == "valid" {
			return "mft valid"
		}
		state = "mft " + o.Status + ": " + o.Reason
	}
	return state
}
