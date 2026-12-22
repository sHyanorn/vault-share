import { useEffect, useState } from 'react'
import { serverInfo, type ServerInfo } from '../share/api.ts'

let known: ServerInfo | null = null
let asking: Promise<ServerInfo> | null = null

/**
 * What the server takes, asked once for all pages of a page load. asked turns
 * true once it has answered, has failed or has taken a second: a page then
 * shows itself without the answer, and the server still refuses what it does
 * not take.
 */
export function useServerInfo(): { info: ServerInfo | null; asked: boolean } {
  const [info, setInfo] = useState(known)
  const [asked, setAsked] = useState(known !== null)
  useEffect(() => {
    asking ??= serverInfo()
    asking
      .then((answer) => setInfo((known = answer)))
      .catch(() => (asking = null))
      .finally(() => setAsked(true))
    const late = setTimeout(() => setAsked(true), 1000)
    return () => clearTimeout(late)
  }, [])
  return { info, asked }
}
