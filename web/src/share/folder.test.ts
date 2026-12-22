import { expect, it } from 'vitest'
import { chosen, dropped } from './folder.ts'
import { MAX_FILES } from './zip.ts'

function fileEntry(fullPath: string): FileSystemEntry {
  const name = fullPath.split('/').at(-1)!
  return {
    isFile: true,
    isDirectory: false,
    name,
    fullPath,
    file: (resolve: (file: File) => void) => resolve(new File([], name)),
  } as unknown as FileSystemEntry
}

/** A folder that lists its entries a few at a time, as browsers do. */
function folderEntry(
  fullPath: string,
  children: FileSystemEntry[],
  batch = 2,
): FileSystemEntry {
  return {
    isFile: false,
    isDirectory: true,
    name: fullPath.split('/').at(-1)!,
    fullPath,
    createReader: () => {
      let at = 0
      return {
        readEntries: (resolve: (entries: FileSystemEntry[]) => void) => {
          resolve(children.slice(at, at + batch))
          at += batch
        },
      }
    },
  } as unknown as FileSystemEntry
}

it('finds every file below the dropped folders, with its path', async () => {
  const found = await dropped([
    folderEntry('/trip', [
      fileEntry('/trip/a.jpg'),
      fileEntry('/trip/b.jpg'),
      folderEntry('/trip/empty', []),
      folderEntry('/trip/day 2', [
        fileEntry('/trip/day 2/c.jpg'),
        fileEntry('/trip/day 2/d.jpg'),
        fileEntry('/trip/day 2/e.jpg'),
      ]),
    ]),
    fileEntry('/notes.txt'),
  ])
  expect(found.map(({ path }) => path)).toEqual([
    'trip/a.jpg',
    'trip/b.jpg',
    'trip/day 2/c.jpg',
    'trip/day 2/d.jpg',
    'trip/day 2/e.jpg',
    'notes.txt',
  ])
})

it('stops reading once there are too many files', async () => {
  const endless = {
    isDirectory: true,
    fullPath: '/endless',
    createReader: () => ({
      readEntries: (resolve: (entries: FileSystemEntry[]) => void) =>
        resolve(Array.from({ length: 1000 }, (_, i) => fileEntry(`/e/${i}`))),
    }),
  } as unknown as FileSystemEntry
  expect((await dropped([endless])).length).toBeGreaterThan(MAX_FILES)
})

it('fails when a folder cannot be read', async () => {
  const locked = {
    isDirectory: true,
    fullPath: '/locked',
    createReader: () => ({
      readEntries: (_: unknown, reject: (error: Error) => void) =>
        reject(new DOMException('denied', 'NotReadableError')),
    }),
  } as unknown as FileSystemEntry
  await expect(dropped([locked])).rejects.toThrow('denied')
})

it('takes the path a folder picker gives, or the name', () => {
  const inFolder = new File([], 'a.jpg')
  Object.defineProperty(inFolder, 'webkitRelativePath', {
    value: 'trip/day 2/a.jpg',
  })
  const alone = new File([], 'b.jpg')
  Object.defineProperty(alone, 'webkitRelativePath', { value: '' })
  expect(chosen([inFolder, alone]).map(({ path }) => path)).toEqual([
    'trip/day 2/a.jpg',
    'b.jpg',
  ])
})
