// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

package store

import (
	"encoding/binary"
	"testing"
)

func BenchmarkZAPKVEncodeDecode(b *testing.B) {
	reqBody := []byte(`{"key":"iam:v1:app:cid:hanzo-app"}`)
	respBody := []byte(`{"value":"{\"owner\":\"admin\",\"name\":\"hanzo-app\"}"}`)

	// Build a valid ZAP KV response frame once for decode benchmark.
	const rootOff = zapKVHeaderSize
	bodyOff := rootOff + 12
	total := (bodyOff + len(respBody) + 7) &^ 7
	respFrame := make([]byte, total)
	copy(respFrame[0:4], zapKVMagic)
	binary.LittleEndian.PutUint16(respFrame[4:6], zapKVVersion)
	binary.LittleEndian.PutUint16(respFrame[6:8], zapKVMsgType)
	binary.LittleEndian.PutUint32(respFrame[8:12], uint32(rootOff))
	binary.LittleEndian.PutUint32(respFrame[12:16], uint32(total))
	binary.LittleEndian.PutUint32(respFrame[rootOff:rootOff+4], 200)
	pos := rootOff + zapKVRespBody
	binary.LittleEndian.PutUint32(respFrame[pos:pos+4], uint32(int32(bodyOff-pos)))
	binary.LittleEndian.PutUint32(respFrame[pos+4:pos+8], uint32(len(respBody)))
	copy(respFrame[bodyOff:], respBody)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		frame := encodeZAPKVRequest("/get", reqBody)
		if len(frame) == 0 {
			b.Fatal("empty frame")
		}
		status, body, err := decodeZAPKVResponse(respFrame)
		if err != nil || status != 200 || len(body) == 0 {
			b.Fatalf("decode: status=%d err=%v", status, err)
		}
	}
}
