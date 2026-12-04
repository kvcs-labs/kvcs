// SPDX-License-Identifier: Apache-2.0

package embedded

/*
#cgo CFLAGS: -I${SRCDIR}/../../crates/kvcs-ffi/include
#cgo LDFLAGS: -lkvcs_ffi
#include "kvcs.h"
*/
import "C"

import "unsafe"

// Error contains a stable, content-free native error code.
type Error string

func (e Error) Error() string { return string(e) }

// Execute passes the original request bytes to the linked library in this process.
func Execute(path string, request []byte) ([]byte, error) {
	if path == "" || len(request) == 0 || uint64(len(path)) > 1<<32-1 || uint64(len(request)) > 1<<32-1 {
		return nil, Error("INVALID_INPUT")
	}
	result := C.kvcs_v1_execute(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(path))), C.uint32_t(len(path)),
		(*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(request))), C.uint32_t(len(request)),
	)
	if result == nil {
		return nil, Error("INTERNAL_ERROR")
	}
	defer C.kvcs_v1_result_free(result)
	size := uint64(C.kvcs_v1_result_len(result))
	if size > uint64(^uint(0)>>1) {
		return nil, Error("RESPONSE_TOO_LARGE")
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(C.kvcs_v1_result_data(result))), int(size))
	if C.kvcs_v1_result_status(result) != 0 {
		return nil, Error(string(data))
	}
	return append([]byte(nil), data...), nil
}
