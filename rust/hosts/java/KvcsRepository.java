// SPDX-License-Identifier: Apache-2.0

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static java.lang.foreign.ValueLayout.*;

/** In-process KVCS access through the versioned C ABI. */
public final class KvcsRepository {
    private final MethodHandle execute, status, data, length, free;
    private final byte[] path;

    /** The caller owns the arena and must keep it open during all calls. */
    public KvcsRepository(Path library, Path database, Arena arena) {
        var symbols = SymbolLookup.libraryLookup(library.toAbsolutePath(), arena);
        var linker = Linker.nativeLinker();
        path = database.toAbsolutePath().toString().getBytes(StandardCharsets.UTF_8);
        execute = linker.downcallHandle(symbols.find("kvcs_v1_execute").orElseThrow(),
            FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT, ADDRESS, JAVA_INT));
        status = linker.downcallHandle(symbols.find("kvcs_v1_result_status").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, ADDRESS));
        data = linker.downcallHandle(symbols.find("kvcs_v1_result_data").orElseThrow(),
            FunctionDescriptor.of(ADDRESS, ADDRESS));
        length = linker.downcallHandle(symbols.find("kvcs_v1_result_len").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, ADDRESS));
        free = linker.downcallHandle(symbols.find("kvcs_v1_result_free").orElseThrow(),
            FunctionDescriptor.ofVoid(ADDRESS));
    }

    public static final class ReplayException extends RuntimeException {
        public ReplayException(String code) { super(code); }
    }

    /** Pass the original JSON bytes and return a copy of the native response. */
    public byte[] execute(byte[] request) throws Throwable {
        if (request.length == 0) throw new ReplayException("INVALID_INPUT");
        try (var call = Arena.ofConfined()) {
            var nativePath = call.allocateFrom(JAVA_BYTE, path);
            var input = call.allocateFrom(JAVA_BYTE, request);
            var result = (MemorySegment) execute.invokeExact(nativePath, path.length, input, request.length);
            if (result.equals(MemorySegment.NULL)) throw new ReplayException("INTERNAL_ERROR");
            try {
                int size = (int) length.invokeExact(result);
                if (size < 0) throw new ReplayException("RESPONSE_TOO_LARGE");
                var pointer = (MemorySegment) data.invokeExact(result);
                byte[] output = pointer.reinterpret(size).toArray(JAVA_BYTE);
                if ((int) status.invokeExact(result) != 0) {
                    throw new ReplayException(new String(output, StandardCharsets.US_ASCII));
                }
                return output;
            } finally {
                free.invokeExact(result);
            }
        }
    }
}
