// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package system

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <copyfile.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>

enum {
	KANGAL_ERR_UNSAFE_QUERY = -67600,
	KANGAL_ERR_FORBIDDEN_RESULT = -67601,
	KANGAL_ERR_SERIALIZATION = -67602
};

typedef struct {
	unsigned char *bytes;
	long length;
	int status;
} kangal_query_result;

static int kangal_fcopyfile_all(int source_fd, int destination_fd) {
	if (fcopyfile(source_fd, destination_fd, NULL, COPYFILE_ALL | COPYFILE_NOCACHE) == 0) {
		return 0;
	}
	return errno == 0 ? EIO : errno;
}

static CFTypeRef kangal_sanitize_value(CFTypeRef value);
static int kangal_result_has_forbidden_value(CFTypeRef result);

static CFDictionaryRef kangal_type_marker(CFTypeID type_id) {
	CFMutableDictionaryRef marker = CFDictionaryCreateMutable(
		kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFStringRef key = CFSTR("__kangal_unsupported_cf_type_id");
	long long numeric_type = (long long)type_id;
	CFNumberRef number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &numeric_type);
	CFDictionarySetValue(marker, key, number);
	CFRelease(number);
	return marker;
}

static CFTypeRef kangal_sanitize_dictionary(CFDictionaryRef dictionary) {
	CFIndex count = CFDictionaryGetCount(dictionary);
	const void **keys = calloc((size_t)count, sizeof(void *));
	const void **values = calloc((size_t)count, sizeof(void *));
	if ((count > 0) && (keys == NULL || values == NULL)) {
		free(keys);
		free(values);
		return NULL;
	}
	CFDictionaryGetKeysAndValues(dictionary, keys, values);
	CFMutableDictionaryRef output = CFDictionaryCreateMutable(
		kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	for (CFIndex i = 0; i < count; i++) {
		CFStringRef key;
		int non_string_key = 0;
		int reserved_source_key = 0;
		if (CFGetTypeID(keys[i]) == CFStringGetTypeID() && CFStringHasPrefix((CFStringRef)keys[i], CFSTR("__kangal_"))) {
			reserved_source_key = 1;
			key = CFStringCreateWithFormat(kCFAllocatorDefault, NULL, CFSTR("__kangal_escaped_source_key_%ld"), (long)i);
		} else if (CFGetTypeID(keys[i]) == CFStringGetTypeID()) {
			key = CFRetain(keys[i]);
		} else {
			non_string_key = 1;
			key = CFStringCreateWithFormat(kCFAllocatorDefault, NULL, CFSTR("__kangal_non_string_key_%ld"), (long)i);
		}
		CFTypeRef clean = kangal_sanitize_value(values[i]);
		if (clean == NULL) {
			clean = kangal_type_marker(CFGetTypeID(values[i]));
		}
		if (non_string_key || reserved_source_key) {
			CFMutableDictionaryRef wrapper = CFDictionaryCreateMutable(
				kCFAllocatorDefault, 0,
				&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			CFTypeRef clean_key = kangal_sanitize_value(keys[i]);
			if (non_string_key) {
				long long key_type = (long long)CFGetTypeID(keys[i]);
				CFNumberRef key_type_number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &key_type);
				CFDictionarySetValue(wrapper, CFSTR("__kangal_non_string_key_cf_type_id"), key_type_number);
				CFRelease(key_type_number);
			} else {
				CFDictionarySetValue(wrapper, CFSTR("__kangal_escaped_source_key"), kCFBooleanTrue);
			}
			CFDictionarySetValue(wrapper, CFSTR("key"), clean_key);
			CFDictionarySetValue(wrapper, CFSTR("value"), clean);
			CFDictionarySetValue(output, key, wrapper);
			CFRelease(clean_key);
			CFRelease(wrapper);
		} else {
			CFDictionarySetValue(output, key, clean);
		}
		CFRelease(clean);
		CFRelease(key);
	}
	free(keys);
	free(values);
	return output;
}

static CFTypeRef kangal_sanitize_array(CFArrayRef array) {
	CFIndex count = CFArrayGetCount(array);
	CFMutableArrayRef output = CFArrayCreateMutable(kCFAllocatorDefault, count, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0; i < count; i++) {
		CFTypeRef value = CFArrayGetValueAtIndex(array, i);
		CFTypeRef clean = kangal_sanitize_value(value);
		if (clean == NULL) {
			clean = kangal_type_marker(CFGetTypeID(value));
		}
		if (!CFPropertyListIsValid(clean, kCFPropertyListBinaryFormat_v1_0)) {
			CFRelease(clean);
			CFMutableDictionaryRef marker = CFDictionaryCreateMutable(
				kCFAllocatorDefault, 0,
				&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			CFDictionarySetValue(marker, CFSTR("__kangal_item_sanitization_error"), kCFBooleanTrue);
			clean = marker;
		}
		CFArrayAppendValue(output, clean);
		CFRelease(clean);
	}
	return output;
}

static CFTypeRef kangal_sanitize_value(CFTypeRef value) {
	if (value == NULL) {
		return CFRetain(kCFNull);
	}
	CFTypeID type_id = CFGetTypeID(value);
	if (type_id == CFStringGetTypeID() ||
		type_id == CFDataGetTypeID() ||
		type_id == CFDateGetTypeID() ||
		type_id == CFNumberGetTypeID() ||
		type_id == CFBooleanGetTypeID() ||
		type_id == CFNullGetTypeID()) {
		return CFRetain(value);
	}
	if (type_id == CFDictionaryGetTypeID()) {
		return kangal_sanitize_dictionary((CFDictionaryRef)value);
	}
	if (type_id == CFArrayGetTypeID()) {
		return kangal_sanitize_array((CFArrayRef)value);
	}
	return kangal_type_marker(type_id);
}

static int kangal_dictionary_has_forbidden_result(CFDictionaryRef dictionary) {
	if (CFDictionaryContainsKey(dictionary, kSecValueData) ||
		CFDictionaryContainsKey(dictionary, kSecValueRef) ||
		CFDictionaryContainsKey(dictionary, kSecValuePersistentRef)) {
		return 1;
	}
	CFIndex count = CFDictionaryGetCount(dictionary);
	const void **values = calloc((size_t)count, sizeof(void *));
	if (count > 0 && values == NULL) {
		return 1;
	}
	CFDictionaryGetKeysAndValues(dictionary, NULL, values);
	for (CFIndex i = 0; i < count; i++) {
		if (kangal_result_has_forbidden_value(values[i])) {
			free(values);
			return 1;
		}
	}
	free(values);
	return 0;
}

static int kangal_result_has_forbidden_value(CFTypeRef result) {
	if (result == NULL) {
		return 0;
	}
	if (CFGetTypeID(result) == CFDictionaryGetTypeID()) {
		return kangal_dictionary_has_forbidden_result((CFDictionaryRef)result);
	}
	if (CFGetTypeID(result) == CFArrayGetTypeID()) {
		CFArrayRef array = (CFArrayRef)result;
		for (CFIndex i = 0; i < CFArrayGetCount(array); i++) {
			if (kangal_result_has_forbidden_value(CFArrayGetValueAtIndex(array, i))) {
				return 1;
			}
		}
	}
	return 0;
}

static int kangal_test_nested_forbidden_result_guard(void) {
	CFMutableDictionaryRef inner = CFDictionaryCreateMutable(
		kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDataRef data = CFDataCreate(kCFAllocatorDefault, NULL, 0);
	CFDictionarySetValue(inner, kSecValueData, data);
	CFMutableDictionaryRef outer = CFDictionaryCreateMutable(
		kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(outer, CFSTR("nested"), inner);
	int guarded = kangal_result_has_forbidden_value(outer);
	CFRelease(outer);
	CFRelease(data);
	CFRelease(inner);
	return guarded;
}

static int kangal_query_is_safe(CFDictionaryRef query) {
	const void *attributes = CFDictionaryGetValue(query, kSecReturnAttributes);
	const void *data = CFDictionaryGetValue(query, kSecReturnData);
	const void *reference = CFDictionaryGetValue(query, kSecReturnRef);
	const void *persistent_reference = CFDictionaryGetValue(query, kSecReturnPersistentRef);
	const void *authentication_ui = CFDictionaryGetValue(query, kSecUseAuthenticationUI);
	const void *limit = CFDictionaryGetValue(query, kSecMatchLimit);
	const void *search_list = CFDictionaryGetValue(query, kSecMatchSearchList);
	// An out-of-contract forced-secret probe against a locked file keychain
	// showed password UI with LAContext alone. Keep this legacy fail value as
	// defense in depth. The caller also rejects secret and reference requests
	// before it opens the keychain.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	return attributes == kCFBooleanTrue &&
		data == kCFBooleanFalse &&
		reference == kCFBooleanFalse &&
		persistent_reference == kCFBooleanFalse &&
		CFEqual(authentication_ui, kSecUseAuthenticationUIFail) &&
		CFEqual(limit, kSecMatchLimitAll) &&
		search_list != NULL &&
		CFGetTypeID(search_list) == CFArrayGetTypeID() &&
		CFArrayGetCount((CFArrayRef)search_list) == 1;
#pragma clang diagnostic pop
}

static CFTypeRef kangal_class_for_id(int class_id) {
	switch (class_id) {
		case 1: return kSecClassGenericPassword;
		case 2: return kSecClassInternetPassword;
		case 3: return kSecClassCertificate;
		case 4: return kSecClassKey;
		case 5: return kSecClassIdentity;
		default: return NULL;
	}
}

static kangal_query_result kangal_query_keychain(
	const char *path,
	int class_id,
	int return_attributes,
	int return_data,
	int return_ref,
	int return_persistent_ref,
	int authentication_ui_fail,
	int match_limit_all,
	int explicit_search_list
) {
	kangal_query_result output = {NULL, 0, 0};
	if (!return_attributes || return_data || return_ref || return_persistent_ref ||
		!authentication_ui_fail || !match_limit_all || !explicit_search_list) {
		output.status = KANGAL_ERR_UNSAFE_QUERY;
		return output;
	}

	SecKeychainRef keychain = NULL;
	// Required to query the verified file-keychain snapshot.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	OSStatus status = SecKeychainOpen(path, &keychain);
#pragma clang diagnostic pop
	if (status != errSecSuccess) {
		output.status = (int)status;
		return output;
	}
	CFTypeRef item_class = kangal_class_for_id(class_id);
	if (item_class == NULL) {
		CFRelease(keychain);
		output.status = errSecParam;
		return output;
	}

	CFMutableDictionaryRef query = CFDictionaryCreateMutable(
		kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFArrayRef search_list = CFArrayCreate(kCFAllocatorDefault, (const void **)&keychain, 1, &kCFTypeArrayCallBacks);
	CFDictionarySetValue(query, kSecClass, item_class);
	CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue);
	CFDictionarySetValue(query, kSecReturnData, kCFBooleanFalse);
	CFDictionarySetValue(query, kSecReturnRef, kCFBooleanFalse);
	CFDictionarySetValue(query, kSecReturnPersistentRef, kCFBooleanFalse);
	// Keep the same noninteractive control that the safety guard requires.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	CFDictionarySetValue(query, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail);
#pragma clang diagnostic pop
	CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitAll);
	CFDictionarySetValue(query, kSecMatchSearchList, search_list);

	if (!kangal_query_is_safe(query)) {
		CFRelease(search_list);
		CFRelease(query);
		CFRelease(keychain);
		output.status = KANGAL_ERR_UNSAFE_QUERY;
		return output;
	}

	CFTypeRef result = NULL;
	status = SecItemCopyMatching(query, &result);
	CFRelease(search_list);
	CFRelease(query);
	CFRelease(keychain);
	output.status = (int)status;
	if (status != errSecSuccess) {
		if (result != NULL) {
			CFRelease(result);
		}
		return output;
	}
	if (kangal_result_has_forbidden_value(result)) {
		CFRelease(result);
		output.status = KANGAL_ERR_FORBIDDEN_RESULT;
		return output;
	}

	CFTypeRef clean = kangal_sanitize_value(result);
	CFRelease(result);
	if (clean == NULL) {
		output.status = KANGAL_ERR_SERIALIZATION;
		return output;
	}
	CFArrayRef normalized;
	if (CFGetTypeID(clean) == CFArrayGetTypeID()) {
		normalized = (CFArrayRef)CFRetain(clean);
	} else {
		normalized = CFArrayCreate(kCFAllocatorDefault, (const void **)&clean, 1, &kCFTypeArrayCallBacks);
	}
	CFRelease(clean);

	CFMutableArrayRef encoded_items = CFArrayCreateMutable(kCFAllocatorDefault, CFArrayGetCount(normalized), &kCFTypeArrayCallBacks);
	for (CFIndex i = 0; i < CFArrayGetCount(normalized); i++) {
		CFTypeRef item = CFArrayGetValueAtIndex(normalized, i);
		CFErrorRef item_error = NULL;
		CFDataRef item_data = CFPropertyListCreateData(
			kCFAllocatorDefault, item, kCFPropertyListBinaryFormat_v1_0, 0, &item_error);
		CFMutableDictionaryRef envelope = CFDictionaryCreateMutable(
			kCFAllocatorDefault, 0,
			&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		long long item_status = item_data == NULL ? KANGAL_ERR_SERIALIZATION : 0;
		CFNumberRef item_status_number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &item_status);
		CFDictionarySetValue(envelope, CFSTR("status"), item_status_number);
		if (item_data != NULL) {
			CFDictionarySetValue(envelope, CFSTR("data"), item_data);
			CFRelease(item_data);
		}
		if (item_error != NULL) {
			CFRelease(item_error);
		}
		CFArrayAppendValue(encoded_items, envelope);
		CFRelease(item_status_number);
		CFRelease(envelope);
	}
	CFRelease(normalized);

	CFErrorRef serialization_error = NULL;
	CFDataRef plist = CFPropertyListCreateData(
		kCFAllocatorDefault, encoded_items, kCFPropertyListBinaryFormat_v1_0, 0, &serialization_error);
	CFRelease(encoded_items);
	if (plist == NULL) {
		if (serialization_error != NULL) {
			CFRelease(serialization_error);
		}
		output.status = KANGAL_ERR_SERIALIZATION;
		return output;
	}
	output.length = (long)CFDataGetLength(plist);
	output.bytes = malloc((size_t)output.length);
	if (output.bytes == NULL && output.length > 0) {
		CFRelease(plist);
		output.status = KANGAL_ERR_SERIALIZATION;
		output.length = 0;
		return output;
	}
	if (output.length > 0) {
		CFDataGetBytes(plist, CFRangeMake(0, output.length), output.bytes);
	}
	CFRelease(plist);
	return output;
}

static kangal_query_result kangal_copy_user_search_list(void) {
	kangal_query_result output = {NULL, 0, 0};
	CFArrayRef search_list = NULL;
	// Required to enumerate configured file-keychain entries.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	OSStatus status = SecKeychainCopyDomainSearchList(kSecPreferencesDomainUser, &search_list);
#pragma clang diagnostic pop
	output.status = (int)status;
	if (status != errSecSuccess) {
		return output;
	}
	CFIndex count = CFArrayGetCount(search_list);
	CFMutableArrayRef entries = CFArrayCreateMutable(kCFAllocatorDefault, count, &kCFTypeArrayCallBacks);
	for (CFIndex i = 0; i < count; i++) {
		SecKeychainRef keychain = (SecKeychainRef)CFArrayGetValueAtIndex(search_list, i);
		char path[PATH_MAX + 1];
		UInt32 path_length = PATH_MAX;
		// Required to recover each configured entry path.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
		OSStatus path_status = SecKeychainGetPath(keychain, &path_length, path);
#pragma clang diagnostic pop
		CFMutableDictionaryRef entry = CFDictionaryCreateMutable(
			kCFAllocatorDefault, 0,
			&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		long long numeric_index = (long long)i;
		long long numeric_status = (long long)path_status;
		CFNumberRef index_number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &numeric_index);
		CFNumberRef status_number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &numeric_status);
		CFDictionarySetValue(entry, CFSTR("index"), index_number);
		CFDictionarySetValue(entry, CFSTR("status"), status_number);
		if (path_status == errSecSuccess) {
			path[path_length] = '\0';
			CFStringRef path_string = CFStringCreateWithBytes(kCFAllocatorDefault, (const UInt8 *)path, path_length, kCFStringEncodingUTF8, false);
			if (path_string != NULL) {
				CFDictionarySetValue(entry, CFSTR("path"), path_string);
				CFRelease(path_string);
			}
		}
		CFArrayAppendValue(entries, entry);
		CFRelease(status_number);
		CFRelease(index_number);
		CFRelease(entry);
	}
	CFRelease(search_list);

	CFMutableDictionaryRef root = CFDictionaryCreateMutable(
		kCFAllocatorDefault, 0,
		&kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	long long effective_uid = (long long)geteuid();
	CFNumberRef uid_number = CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &effective_uid);
	CFDictionarySetValue(root, CFSTR("effective_uid"), uid_number);
	CFDictionarySetValue(root, CFSTR("entries"), entries);
	CFRelease(uid_number);

	CFErrorRef serialization_error = NULL;
	CFDataRef plist = CFPropertyListCreateData(
		kCFAllocatorDefault, root, kCFPropertyListBinaryFormat_v1_0, 0, &serialization_error);
	CFRelease(root);
	CFRelease(entries);
	if (plist == NULL) {
		if (serialization_error != NULL) {
			CFRelease(serialization_error);
		}
		output.status = KANGAL_ERR_SERIALIZATION;
		return output;
	}
	output.length = (long)CFDataGetLength(plist);
	output.bytes = malloc((size_t)output.length);
	if (output.bytes == NULL && output.length > 0) {
		CFRelease(plist);
		output.status = KANGAL_ERR_SERIALIZATION;
		output.length = 0;
		return output;
	}
	if (output.length > 0) {
		CFDataGetBytes(plist, CFRangeMake(0, output.length), output.bytes);
	}
	CFRelease(plist);
	return output;
}
*/
import "C"

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"syscall"
	"unsafe"

	"howett.net/plist"
)

func queryKeychainItems(ctx context.Context, path string, class keychainItemClass, policy keychainQueryPolicy) (keychainQueryResult, error) {
	if err := ctx.Err(); err != nil {
		return keychainQueryResult{}, err
	}
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	result := C.kangal_query_keychain(
		cPath,
		C.int(class.NativeID),
		boolToCInt(policy.ReturnAttributes),
		boolToCInt(policy.ReturnData),
		boolToCInt(policy.ReturnRef),
		boolToCInt(policy.ReturnPersistentRef),
		boolToCInt(policy.AuthenticationUIFail),
		boolToCInt(policy.MatchLimitAll),
		boolToCInt(policy.ExplicitSearchList),
	)
	queryResult := keychainQueryResult{Status: int32(result.status)}
	if result.bytes != nil {
		defer C.free(unsafe.Pointer(result.bytes))
	}
	if result.status == C.int(errSecItemNotFound) {
		return queryResult, nil
	}
	if result.status != 0 {
		return queryResult, fmt.Errorf("keychain_items: SecItem query failed for %s: OSStatus %d", class.Name, int32(result.status))
	}
	if result.length == 0 {
		return queryResult, nil
	}
	maxInt := int64(^uint(0) >> 1)
	if int64(result.length) < 0 || int64(result.length) > maxInt {
		return queryResult, fmt.Errorf("keychain_items: sanitized attribute plist length %d is not representable", int64(result.length))
	}
	data := bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(result.bytes)), int(result.length)))
	items, err := decodeQueryItems(data)
	if err != nil {
		return queryResult, fmt.Errorf("keychain_items: decode sanitized attribute plist for %s: %w", class.Name, err)
	}
	queryResult.Items = items
	return queryResult, nil
}

func decodeQueryItems(data []byte) ([]map[string]any, error) {
	var envelopes []map[string]any
	if err := plist.NewDecoder(bytes.NewReader(data)).Decode(&envelopes); err != nil {
		return nil, err
	}
	var items []map[string]any
	for index, envelope := range envelopes {
		status, ok := keychainInt64(envelope["status"])
		itemData, dataOK := envelope["data"].([]byte)
		if !ok || status != 0 || !dataOK {
			items = append(items, map[string]any{
				"__kangal_item_sanitization_error": true,
				"decode_error":                     fmt.Sprintf("item envelope %d status=%v data_type=%T", index, envelope["status"], envelope["data"]),
			})
			continue
		}
		var item map[string]any
		if err := plist.NewDecoder(bytes.NewReader(itemData)).Decode(&item); err != nil {
			items = append(items, map[string]any{
				"__kangal_item_sanitization_error": true,
				"decode_error":                     fmt.Sprintf("decode item %d: %v", index, err),
			})
			continue
		}
		items = append(items, item)
	}
	return items, nil
}

func boolToCInt(value bool) C.int {
	if value {
		return 1
	}
	return 0
}

func testNativeGuard() bool {
	return C.kangal_test_nested_forbidden_result_guard() == 1
}

func copyKeychainSnapshot(sourceFD, destinationFD uintptr) error {
	if errno := C.kangal_fcopyfile_all(C.int(sourceFD), C.int(destinationFD)); errno != 0 {
		return fmt.Errorf("fcopyfile keychain data and metadata: %w", syscall.Errno(errno))
	}
	return nil
}

func writeSearchList(output io.Writer) error {
	result := C.kangal_copy_user_search_list()
	if result.bytes != nil {
		defer C.free(unsafe.Pointer(result.bytes))
	}
	if result.status != 0 {
		return fmt.Errorf("SecKeychainCopyDomainSearchList: OSStatus %d", int32(result.status))
	}
	if result.length < 0 || uint64(result.length) > uint64(^uint(0)>>1) {
		return fmt.Errorf("configured search-list plist length %d is not representable", int64(result.length))
	}
	data := bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(result.bytes)), int(result.length)))
	if _, err := output.Write(data); err != nil {
		return fmt.Errorf("write configured search-list plist: %w", err)
	}
	return nil
}
