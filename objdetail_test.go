// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

// 이름 DER -> cn / serialNumber 와 문자열 형식 (PrintableString / UTF8String)
func TestNameDetail(t *testing.T) {
	rdn := func(oid asn1.ObjectIdentifier, tag int, s string) pkix.RelativeDistinguishedNameSET {
		return pkix.RelativeDistinguishedNameSET{{Type: oid, Value: asn1.RawValue{Tag: tag, Bytes: []byte(s)}}}
	}
	seq := pkix.RDNSequence{
		rdn(asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.TagUTF8String, "ABCD"),
		rdn(asn1.ObjectIdentifier{2, 5, 4, 5}, asn1.TagPrintableString, "0123"),
		rdn(asn1.ObjectIdentifier{2, 5, 4, 10}, asn1.TagPrintableString, "Org"),
	}
	der, err := asn1.Marshal(seq)
	if err != nil {
		t.Fatal(err)
	}
	m := nameDetail(der)
	if m["cn"] != "ABCD" || m["cn_type"] != "UTF8String" || m["serialNumber"] != "0123" || m["serialNumber_type"] != "PrintableString" {
		t.Fatalf("name = %v", m)
	}
	if o, _ := m["other_attrs"].([]string); len(o) != 1 || o[0] != "2.5.4.10" {
		t.Fatalf("other_attrs = %v", m["other_attrs"])
	}
	if nameDetail([]byte{1, 2, 3}) != nil {
		t.Fatal("bad DER must give nil")
	}
}
