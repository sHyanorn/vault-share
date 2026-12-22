// How the browser talks to vaultd: JSON requests under one base path, and
// the error envelope every failed one comes back with.

export const base = '/api/v1'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  /** The seconds the server asks to wait before another try, when it does. */
  readonly retryAfter?: number

  constructor(status: number, code: string, retryAfter?: number) {
    super(`${status} ${code}`)
    this.status = status
    this.code = code
    this.retryAfter = retryAfter
  }
}

/** The error an answer other than the expected one stands for. */
export async function refusal(res: Response): Promise<ApiError> {
  return new ApiError(
    res.status,
    errorCode(await res.text()),
    waitSeconds(res.headers.get('Retry-After')),
  )
}

/** The seconds a Retry-After header names; vaultd sends no dates in it. */
export function waitSeconds(header: string | null): number | undefined {
  return header && /^\d+$/.test(header) ? Number(header) : undefined
}

let sessionEnded: ((error: ApiError) => void) | null = null

/**
 * Calls handler when the server says this browser's session is gone,
 * whichever request finds out. Returns a function that stops the calls.
 */
export function onSessionEnded(handler: (error: ApiError) => void): () => void {
  sessionEnded = handler
  return () => {
    if (sessionEnded === handler) sessionEnded = null
  }
}

/**
 * With status, that is the one success status the endpoint answers and any
 * other answer is an error. With keepalive, the request is delivered even if
 * the page closes meanwhile.
 */
export async function request<T>(
  method: string,
  path: string,
  options: {
    body?: unknown
    ownerToken?: string
    status?: number
    keepalive?: boolean
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {}
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (options.ownerToken)
    headers['Authorization'] = `Bearer ${options.ownerToken}`
  let res: Response
  try {
    res = await fetch(base + path, {
      method,
      headers,
      body:
        options.body === undefined ? undefined : JSON.stringify(options.body),
      keepalive: options.keepalive,
    })
  } catch {
    throw new ApiError(0, 'network')
  }
  if (!res.ok || (options.status && res.status !== options.status)) {
    const error = await refusal(res)
    if (error.code === 'unauthenticated') sessionEnded?.(error)
    throw error
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

/** The code of an API error envelope, or 'unknown'. */
export function errorCode(body: string): string {
  try {
    const parsed: unknown = JSON.parse(body)
    if (typeof parsed === 'object' && parsed !== null) {
      const error = (parsed as { error?: { code?: unknown } }).error
      if (error && typeof error.code === 'string') return error.code
    }
  } catch {
    // not an API envelope
  }
  return 'unknown'
}
