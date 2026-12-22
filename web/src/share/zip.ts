// A folder, or several files, are shared as one zip, which the browser packs as it reads
// them and then encrypts like any single file (D041).

import { makeZip, predictLength } from 'client-zip'
import type { Upload } from './share.ts'

/**
 * The most files one share takes. client-zip writes the entry count in 16
 * bits and adds a Zip64 end record only for sizes past 4 GiB, so with more
 * files the count is wrong and unzip reports the zip as damaged.
 */
export const MAX_FILES = 65_535

/** A zip counts its years from 1980; client-zip dates 1979 to 2107. */
const firstDay = new Date(1980, 0, 1)

/** A chosen file and its path in the folder it came with, or its name. */
export interface Chosen {
  file: File
  path: string
}

/**
 * One file as it is; a folder, or two or more files, as a zip of their paths
 * and bytes, stored without compression and named after the folder or the
 * first of them. Each call to stream() packs the files afresh as they are
 * read, so no copy of the zip is held whole.
 */
export function packFiles(files: readonly Chosen[]): Upload {
  const [first] = files
  if (files.length === 1 && !first!.path.includes('/')) return first!.file
  const names = uniquePaths(files.map(({ path }) => path))
  const entries = files.map(({ file }, i) => ({
    input: file,
    name: names[i],
    lastModified: new Date(Math.max(file.lastModified, +firstDay)),
  }))
  return {
    files: files.length,
    name: zipName(files),
    type: 'application/zip',
    size: Number(predictLength(entries)),
    stream: () => makeZip(entries),
  }
}

/** Named after what was chosen: "trip.zip", "report.pdf and 2 more.zip". */
function zipName(files: readonly Chosen[]): string {
  const folders = new Set<string>()
  let count = 0
  for (const { path } of files) {
    const slash = path.indexOf('/')
    if (slash < 0) count++
    else folders.add(path.slice(0, slash))
  }
  count += folders.size
  const [first] = files[0]!.path.split('/')
  return count === 1 ? `${first}.zip` : `${first} and ${count - 1} more.zip`
}

/**
 * The paths as given, with a repeated one numbered before its extension,
 * "a.txt" then "a (2).txt". Paths that differ only in case count as repeats,
 * so no entry replaces another when the zip is unpacked on Windows or macOS,
 * and so does a file with the path of a folder, which cannot be unpacked
 * beside it.
 */
function uniquePaths(paths: readonly string[]): string[] {
  const taken = new Set<string>()
  for (const path of paths)
    for (let i = path.indexOf('/'); i > 0; i = path.indexOf('/', i + 1))
      taken.add(path.slice(0, i).toLowerCase())
  return paths.map((path) => {
    const name = path.lastIndexOf('/') + 1
    const dot = path.lastIndexOf('.')
    const stem = dot > name ? path.slice(0, dot) : path
    const extension = dot > name ? path.slice(dot) : ''
    let unique = path
    for (let n = 2; taken.has(unique.toLowerCase()); n++)
      unique = `${stem} (${n})${extension}`
    taken.add(unique.toLowerCase())
    return unique
  })
}
