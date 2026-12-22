// Stand-ins for the browser's storage and Web Locks.

/** Entries are enumerable properties, as those of a Storage are. */
export function fakeStorage(): Storage {
  const methods = {
    getItem(this: Record<string, string>, key: string) {
      return Object.hasOwn(this, key) ? this[key]! : null
    },
    setItem(this: Record<string, string>, key: string, value: string) {
      this[key] = value
    },
    removeItem(this: Record<string, string>, key: string) {
      delete this[key]
    },
  }
  return Object.create(methods) as Storage
}

/** One holder at a time; a request that must wait fails at once. */
export function fakeLocks() {
  const held = new Set<string>()
  return {
    async request(
      name: string,
      options: { ifAvailable?: boolean },
      callback: (lock: object | null) => unknown,
    ) {
      if (held.has(name)) {
        if (options.ifAvailable) return callback(null)
        throw new DOMException('timed out', 'TimeoutError')
      }
      held.add(name)
      try {
        return await callback({ name })
      } finally {
        held.delete(name)
      }
    },
  }
}
