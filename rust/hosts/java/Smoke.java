// SPDX-License-Identifier: Apache-2.0

import java.lang.foreign.Arena;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class Smoke {
    public static void main(String[] args) throws Throwable {
        try (var library = Arena.ofConfined()) {
            var repo = new KvcsRepository(Path.of(args[0]), Path.of(args[1]), library);
            for (var request : Files.readAllLines(Path.of(args[2]))) {
                try {
                    var result = repo.execute(request.getBytes(StandardCharsets.UTF_8));
                    System.out.println(new String(result, StandardCharsets.UTF_8));
                } catch (KvcsRepository.ReplayException error) {
                    System.out.println("error:" + error.getMessage());
                }
            }
        }
    }
}
