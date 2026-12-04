// SPDX-License-Identifier: Apache-2.0

export interface EmbeddedRepository {
  execute(request: Uint8Array): Uint8Array;
}

export function openRepository(options: {
  addonPath: string;
  databasePath: string;
}): EmbeddedRepository;
