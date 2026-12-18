// Several files are shared as one zip, which the browser packs as it reads
// them and then encrypts like any single file (D041).

import { makeZip, predictLength } from 'client-zip'
import type { Upload } from './share.ts'

/**
 * The most files one share takes. client-zip writes the entry count in 16
 * bits and adds a Zip64 end record only for sizes past 4 GiB, so with more
 * files the count is wrong and unzip reports the zip as damaged.
 */
export const MAX_FILES = 65_535

/**
 * One file as it is; two or more as a zip of their names and bytes, stored
 * without compression and named after the first file. Each call to stream()
 * packs the files afresh as they are read, so no copy of the zip is held
 * whole.
 */
export function packFiles(files: readonly File[]): Upload {
  if (files.length === 1) return files[0]
  const names = uniqueNames(files.map((file) => file.name))
  const entries = files.map((input, i) => ({ input, name: names[i] }))
  return {
    name: `${files[0].name} and ${files.length - 1} more.zip`,
    type: 'application/zip',
    size: Number(predictLength(entries)),
    stream: () => makeZip(entries),
  }
}

/**
 * The names as given, with a repeat numbered before its extension, "a.txt"
 * then "a (2).txt". Names that differ only in case count as repeats, so no
 * entry replaces another when the zip is unpacked on Windows or macOS.
 */
function uniqueNames(names: readonly string[]): string[] {
  const taken = new Set<string>()
  return names.map((name) => {
    const dot = name.lastIndexOf('.')
    const stem = dot > 0 ? name.slice(0, dot) : name
    const extension = dot > 0 ? name.slice(dot) : ''
    let unique = name
    for (let n = 2; taken.has(unique.toLowerCase()); n++)
      unique = `${stem} (${n})${extension}`
    taken.add(unique.toLowerCase())
    return unique
  })
}
