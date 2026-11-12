// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package chrome

import "encoding/binary"

// protoLenField encodes a length-delimited (wire type 2) protobuf field.
func protoLenField(fieldNum int, data []byte) []byte {
	tag := uint64(fieldNum)<<3 | 2
	out := binary.AppendUvarint(nil, tag)
	out = binary.AppendUvarint(out, uint64(len(data)))
	return append(out, data...)
}

// protoVarintField encodes a varint (wire type 0) protobuf field.
func protoVarintField(fieldNum int, v uint64) []byte {
	tag := uint64(fieldNum) << 3 // wire type 0
	out := binary.AppendUvarint(nil, tag)
	return binary.AppendUvarint(out, v)
}

// notificationValue builds a NotificationDatabaseDataProto with an embedded
// NotificationData (field 4) carrying the given strings and a direction enum.
func notificationValue(title, lang, body, tag, icon string) []byte {
	var inner []byte
	inner = append(inner, protoLenField(1, []byte(title))...)
	inner = append(inner, protoVarintField(2, 1)...) // direction enum; parser skips it in basic tests
	if lang != "" {
		inner = append(inner, protoLenField(3, []byte(lang))...)
	}
	inner = append(inner, protoLenField(4, []byte(body))...)
	inner = append(inner, protoLenField(5, []byte(tag))...)
	inner = append(inner, protoLenField(6, []byte(icon))...)
	return protoLenField(4, inner) // NotificationData is field 4 of the outer proto
}

// notificationKey builds a platform-notification LevelDB key:
// "[RECORD_TYPE]:[origin_encoded]\x00[type_byte]#[notification_url]".
func notificationKey(recordType, originEncoded, notificationURL string) []byte {
	return notificationKeyWithType(recordType, originEncoded, "p", notificationURL)
}

func notificationKeyWithType(recordType, originEncoded, typeBytes, notificationURL string) []byte {
	size := len(recordType) + 1 + len(originEncoded) + 1 + len(typeBytes) + 1 + len(notificationURL)
	b := make([]byte, 0, size)
	b = append(b, recordType...)
	b = append(b, ':')
	b = append(b, originEncoded...)
	b = append(b, 0x00)
	b = append(b, typeBytes...)
	b = append(b, '#')
	b = append(b, notificationURL...)
	return b
}
