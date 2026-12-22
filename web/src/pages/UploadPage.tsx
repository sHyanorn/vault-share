import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type KeyboardEvent,
} from 'react'
import { keepShare } from '../account/files.ts'
import { useAccount, useSession } from '../account/session.ts'
import {
  MIN_PASSWORD_LENGTH,
  encryptedSize,
  passwordTooShort,
} from '../crypto/index.ts'
import { ApiError } from '../http.ts'
import { serverInfo } from '../share/api.ts'
import { formatBytes, formatExpiry } from '../share/format.ts'
import {
  deleteShare,
  uploadFile,
  type ExpiresIn,
  type Progress as ShareProgress,
  type Share,
  type Upload,
} from '../share/share.ts'
import { chosen, dropped } from '../share/folder.ts'
import { MAX_FILES, packFiles, type Chosen } from '../share/zip.ts'
import { Button, Hero, Progress, Segmented, Stepper } from '../ui/controls.tsx'
import { copyText, useCopy } from '../ui/copy.ts'
import { describeError } from '../ui/errors.ts'
import { useLeaveWarning } from '../ui/leave.ts'
import { CheckIcon, FileIcon, LinkOffIcon, UploadIcon } from '../ui/icons.tsx'
import { Link } from '../ui/RouterProvider.tsx'
import SignInPage from './SignInPage.tsx'

type Phase =
  | { kind: 'pick' }
  | { kind: 'working'; progress: ShareProgress }
  | { kind: 'done'; share: Share }
  | { kind: 'deleted' }
  | { kind: 'error'; message: string }

const expiryOptions: { value: ExpiresIn; label: string }[] = [
  { value: 3600, label: '1 hour' },
  { value: 86400, label: '1 day' },
  { value: 604800, label: '7 days' },
]

export default function UploadPage() {
  const [upload, setUpload] = useState<Upload | null>(null)
  /** False until the server has said what it takes, or has taken too long. */
  const [asked, setAsked] = useState(false)
  /** The server's limit in bytes, once it is known. */
  const [limit, setLimit] = useState<number | null>(null)
  /** Whether the server lets only signed-in users upload. */
  const [accountUploads, setAccountUploads] = useState(false)
  /** Why the files last chosen cannot be shared. */
  const [refusal, setRefusal] = useState<string | null>(null)
  /** Whether the files of a dropped folder are being listed. */
  const [reading, setReading] = useState(false)
  const [expiresIn, setExpiresIn] = useState<ExpiresIn>(86400)
  const [maxDownloads, setMaxDownloads] = useState(1)
  const [password, setPassword] = useState<string | null>(null)
  const [phase, setPhase] = useState<Phase>({ kind: 'pick' })
  /** Records whose content did not arrive, by id, with their owner tokens. */
  const unsent = useRef(new Map<string, string>())
  const { state } = useSession()
  const account = useAccount()
  // An opened field left empty means no password.
  const shortPassword = Boolean(password) && passwordTooShort(password!)

  useLeaveWarning(phase.kind === 'working')

  useEffect(() => {
    // Without an answer the server still refuses what it does not take.
    serverInfo()
      .then((info) => {
        setLimit(info.maxFileBytes)
        setAccountUploads(info.accountUploads)
      })
      .catch(() => {})
      .finally(() => setAsked(true))
    const late = setTimeout(() => setAsked(true), 1000)
    return () => clearTimeout(late)
  }, [])

  /**
   * A folder or several files go up as one zip, shown here by its name and
   * size.
   */
  function choose(files: Chosen[]) {
    if (files.length === 0) {
      setRefusal('There are no files in the folder.')
      return
    }
    if (files.length > MAX_FILES) {
      setRefusal(`Choose at most ${MAX_FILES.toLocaleString('en-US')} files.`)
      return
    }
    const packed = packFiles(files)
    if (limit !== null && encryptedSize(packed.size) > limit) {
      setRefusal(
        `Too large: ${formatBytes(packed.size)}. This server takes up to ${formatBytes(limit)}.`,
      )
      return
    }
    setRefusal(null)
    setUpload(packed)
  }

  async function chooseDropped(entries: FileSystemEntry[]) {
    setRefusal(null)
    setReading(true)
    try {
      choose(await dropped(entries))
    } catch {
      setRefusal('Folders cannot be shared. Choose the files in the folder.')
    } finally {
      setReading(false)
    }
  }

  /**
   * Deletes what failed uploads left, which gives back their place in the
   * quota and budget (D021). One that cannot be deleted now is tried again.
   */
  async function discardUnsent() {
    for (const [id, ownerToken] of unsent.current) {
      try {
        await deleteShare(id, ownerToken)
        unsent.current.delete(id)
      } catch {
        // The server deletes the record within the hour.
      }
    }
  }

  async function start() {
    if (!upload) return
    setPhase({
      kind: 'working',
      progress: { phase: 'encrypting', fraction: 0 },
    })
    await discardUnsent()
    try {
      const share = await uploadFile(
        upload,
        {
          expiresIn,
          maxDownloads,
          password: password || undefined,
          onCreated: (id, ownerToken) => unsent.current.set(id, ownerToken),
          keep: account ? (created) => keepShare(account, created) : undefined,
        },
        (progress) => setPhase({ kind: 'working', progress }),
      )
      unsent.current.delete(share.id)
      setPhase({ kind: 'done', share })
    } catch (error) {
      if (error instanceof ApiError && error.code === 'unauthenticated') {
        // The session ended since the file was chosen. The form waits behind
        // the sign-in as it was.
        setAccountUploads(true)
        setPhase({ kind: 'pick' })
      } else {
        setPhase({ kind: 'error', message: describeError(error, 'upload') })
      }
    }
    void discardUnsent()
  }

  /** Back to the form for another try, its options as they were. */
  function chooseAgain() {
    setUpload(null)
    setPhase({ kind: 'pick' })
  }

  /** A new share: it must not go out under the last one's password. */
  function reset() {
    setPassword(null)
    chooseAgain()
  }

  switch (phase.kind) {
    case 'working':
      return (
        <section key="working" className="card stack enter">
          <FileRow file={upload!} />
          <Progress
            label={
              phase.progress.phase === 'encrypting' ? 'Encrypting' : 'Uploading'
            }
            fraction={phase.progress.fraction}
          />
        </section>
      )
    case 'done':
      return (
        <Result
          key="done"
          share={phase.share}
          maxDownloads={maxDownloads}
          onDeleted={() => setPhase({ kind: 'deleted' })}
          onReset={reset}
        />
      )
    case 'deleted':
      return (
        <section key="deleted" className="card stack enter">
          <Hero
            icon={<LinkOffIcon />}
            title="Deleted"
            text="The link no longer works."
            tone="muted"
          />
          <button type="button" className="link-btn" onClick={reset}>
            Share another file
          </button>
        </section>
      )
    case 'error':
      return (
        <section key="error" className="card stack enter" role="alert">
          <Hero
            icon={<LinkOffIcon />}
            title="Upload failed"
            text={phase.message}
            tone="muted"
          />
          <Button onClick={start}>Try again</Button>
          <button type="button" className="link-btn" onClick={chooseAgain}>
            Choose another file
          </button>
        </section>
      )
    default:
      if (!asked)
        return <div className="card placeholder-card" aria-busy="true" />
      if (accountUploads && state.status === 'signed-out')
        return <SignInPage reason="Sharing files here needs an account." />
      // A sign-in form would say that this browser is signed out.
      if (accountUploads && state.status === 'unchecked') return null
      return (
        <section key="pick" className="card stack enter">
          {upload ? (
            <FileRow file={upload} onChange={() => setUpload(null)} />
          ) : (
            <>
              <DropZone
                limit={limit}
                onFiles={choose}
                onEntries={chooseDropped}
              />
              {'webkitdirectory' in HTMLInputElement.prototype && (
                <FolderButton onFiles={choose} />
              )}
            </>
          )}
          {reading && (
            <p className="fine" role="status">
              Reading the folder…
            </p>
          )}
          {refusal && (
            <p className="fine" role="alert">
              {refusal}
            </p>
          )}
          <div className="options">
            <Segmented
              label="Expires"
              options={expiryOptions}
              value={expiresIn}
              onChange={setExpiresIn}
            />
            <Stepper
              label="Downloads"
              value={maxDownloads}
              min={1}
              max={100}
              onChange={setMaxDownloads}
            />
          </div>
          {password === null ? (
            <button
              type="button"
              className="link-btn"
              onClick={() => setPassword('')}
            >
              Add a password
            </button>
          ) : (
            <label className="field">
              <span id="password-label">Password</span>
              <input
                className="text"
                type="password"
                autoComplete="new-password"
                autoFocus
                aria-labelledby="password-label"
                aria-describedby="password-hint"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
              <span id="password-hint" className="hint">
                At least {MIN_PASSWORD_LENGTH} characters
              </span>
            </label>
          )}
          <Button onClick={start} disabled={!upload || shortPassword}>
            Create link
          </Button>
        </section>
      )
  }
}

interface DropZoneProps {
  limit: number | null
  onFiles: (files: Chosen[]) => void
  onEntries: (entries: FileSystemEntry[]) => void
}

function DropZone({ limit, onFiles, onEntries }: DropZoneProps) {
  const [active, setActive] = useState(false)

  function drop(event: DragEvent) {
    event.preventDefault()
    setActive(false)
    // The items are empty once this handler has returned.
    const entries = Array.from(event.dataTransfer.items)
      .map((item) => item.webkitGetAsEntry())
      .filter((entry) => entry !== null)
    if (entries.some((entry) => entry.isDirectory)) {
      onEntries(entries)
      return
    }
    const { files } = event.dataTransfer
    if (files.length > 0) onFiles(chosen(files))
  }

  function pick(event: ChangeEvent<HTMLInputElement>) {
    const { files } = event.target
    if (files && files.length > 0) onFiles(chosen(files))
  }

  return (
    <label
      className={`drop ${active ? 'active' : ''}`}
      onDragOver={(event) => {
        event.preventDefault()
        setActive(true)
      }}
      onDragLeave={() => setActive(false)}
      onDrop={drop}
    >
      <input type="file" multiple onChange={pick} />
      <UploadIcon />
      <strong>Choose files</strong>
      <span>
        or drop them here
        {limit !== null && `, up to ${formatBytes(limit)}`}
      </span>
    </label>
  )
}

function FolderButton({ onFiles }: { onFiles: (files: Chosen[]) => void }) {
  const input = useRef<HTMLInputElement>(null)
  useEffect(() => {
    // Not an attribute that React's types know.
    input.current!.webkitdirectory = true
  }, [])
  return (
    <>
      <button
        type="button"
        className="link-btn"
        onClick={() => input.current?.click()}
      >
        Choose a folder
      </button>
      <input
        ref={input}
        type="file"
        hidden
        onChange={(event) => onFiles(chosen(event.target.files ?? []))}
      />
    </>
  )
}

function FileRow({ file, onChange }: { file: Upload; onChange?: () => void }) {
  return (
    <div className="file">
      <FileIcon />
      <div>
        <div className="name">{file.name}</div>
        <div className="meta">{formatBytes(file.size)}</div>
      </div>
      {onChange && (
        <button type="button" className="change" onClick={onChange}>
          Change
        </button>
      )}
    </div>
  )
}

interface ResultProps {
  share: Share
  maxDownloads: number
  onDeleted: () => void
  onReset: () => void
}

function Result({ share, maxDownloads, onDeleted, onReset }: ResultProps) {
  const { copied, copy } = useCopy()
  const [confirming, setConfirming] = useState(false)
  const [deleteError, setDeleteError] = useState(false)
  const linkRef = useRef<HTMLElement>(null)
  const deleteRef = useRef<HTMLButtonElement>(null)
  const returnFocus = useRef(false)

  useEffect(() => {
    if (!confirming && returnFocus.current) {
      returnFocus.current = false
      deleteRef.current?.focus()
    }
  }, [confirming])

  async function copyLink() {
    // No clipboard access: leave the link selected for a manual copy.
    if (!(await copy(share.link)) && linkRef.current)
      window.getSelection()?.selectAllChildren(linkRef.current)
  }

  function openConfirm() {
    setDeleteError(false)
    setConfirming(true)
  }

  function keep() {
    returnFocus.current = true
    setConfirming(false)
  }

  async function remove() {
    try {
      await deleteShare(share.id, share.ownerToken)
      onDeleted()
    } catch {
      setDeleteError(true)
    }
  }

  function onConfirmKey(event: KeyboardEvent) {
    if (event.key === 'Escape') keep()
  }

  const downloads =
    maxDownloads === 1 ? '1 download' : `${maxDownloads} downloads`
  return (
    <section className="card stack enter">
      <Hero icon={<CheckIcon />} title="Your link is ready" tone="ok" />
      <div className="share-link">
        <code ref={linkRef}>{share.link}</code>
        <Button variant="quiet" onClick={copyLink}>
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </div>
      <div className="summary">
        <span>
          Expires in {formatExpiry(share.expiresAt)} · {downloads}
          {share.protected && ' · Password'}
        </span>
      </div>
      {share.kept === true && (
        <Link to="/files" className="kept-note">
          Saved to My files
        </Link>
      )}
      {share.kept === false && (
        <p className="fine">Could not save it to My files.</p>
      )}
      <div className="field">
        <span>Delete link</span>
        <div className="share-link">
          <code>{share.deleteLink}</code>
          <Button variant="quiet" onClick={() => copyText(share.deleteLink)}>
            Copy
          </Button>
        </div>
      </div>
      {confirming ? (
        <div
          className="confirm"
          role="alertdialog"
          aria-label="Delete this file"
          aria-describedby="confirm-text"
          onKeyDown={onConfirmKey}
        >
          <span id="confirm-text">
            {deleteError
              ? 'Could not delete. Try again.'
              : 'Delete now? The link stops working.'}
          </span>
          <div>
            <Button variant="quiet" onClick={keep} autoFocus>
              Keep
            </Button>
            <Button variant="danger" onClick={remove}>
              Delete
            </Button>
          </div>
        </div>
      ) : (
        <div className="footer-actions">
          <button type="button" className="link-btn" onClick={onReset}>
            Share another file
          </button>
          <button
            type="button"
            className="link-btn danger"
            ref={deleteRef}
            onClick={openConfirm}
          >
            Delete file
          </button>
        </div>
      )}
    </section>
  )
}
