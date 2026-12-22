// The files of a folder, dropped or chosen, each with its path in it (D041).

import { MAX_FILES, type Chosen } from './zip.ts'

/** Files as a file input gives them, from a folder or not. */
export function chosen(files: Iterable<File>): Chosen[] {
  return Array.from(files, (file) => ({
    file,
    path: file.webkitRelativePath || file.name,
  }))
}

/**
 * Every file among the dropped entries and in the folders below them; empty
 * folders leave nothing. Stops once there are more files than a share takes,
 * and fails when the browser cannot read a folder.
 */
export async function dropped(
  entries: readonly FileSystemEntry[],
): Promise<Chosen[]> {
  const found: Chosen[] = []
  await collect(entries, found)
  return found
}

async function collect(entries: readonly FileSystemEntry[], found: Chosen[]) {
  for (const entry of entries) {
    if (found.length > MAX_FILES) return
    if (entry.isDirectory) {
      const reader = (entry as FileSystemDirectoryEntry).createReader()
      // Each call gives some of the entries, 100 in Chromium, and the last
      // one none.
      for (;;) {
        const some = await new Promise<FileSystemEntry[]>((resolve, reject) =>
          reader.readEntries(resolve, reject),
        )
        if (some.length === 0) break
        await collect(some, found)
        if (found.length > MAX_FILES) return
      }
    } else {
      const file = await new Promise<File>((resolve, reject) =>
        (entry as FileSystemFileEntry).file(resolve, reject),
      )
      found.push({ file, path: entry.fullPath.replace(/^\//, '') })
    }
  }
}
