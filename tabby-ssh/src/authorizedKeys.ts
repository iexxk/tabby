import * as fs from 'fs/promises'
import * as os from 'os'
import * as path from 'path'

export interface ParsedPublicKey {
    type: string
    blob: string
    line: string
}

export const KEY_OK_MARKER = 'TABBY_KEY_OK'
export const DEFAULT_PRIVATE_KEY_PATH = '~/.ssh/id_ed25519'

export function parseAuthorizedKey (input: string): ParsedPublicKey {
    const parts = input.trim().split(/\s+/).filter(Boolean)
    if (parts.length < 2) {
        throw new Error('公钥格式无效（应为 "类型 base64 [注释]"）')
    }
    const [type, blob, ...commentParts] = parts
    if (!/^[A-Za-z0-9@._+-]+$/.test(type) || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob) || blob.length < 16) {
        throw new Error('公钥格式无效（应为 "类型 base64 [注释]"）')
    }
    const comment = commentParts.join(' ')
    return {
        type,
        blob,
        line: comment ? `${type} ${blob} ${comment}` : `${type} ${blob}`,
    }
}

export function shellQuote (value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`
}

export function wrapRemoteScript (script: string): string {
    const encoded = Buffer.from(script, 'utf8').toString('base64')
    return `echo '${encoded}' | base64 -d | sh`
}

export function buildEnableCommand (key: ParsedPublicKey): string {
    const script = [
        `set -e`,
        `umask 077`,
        `d="$HOME/.ssh"`,
        `f="$d/authorized_keys"`,
        `t=${shellQuote(key.type)}`,
        `b=${shellQuote(key.blob)}`,
        `line=${shellQuote(key.line)}`,
        `mkdir -p "$d"`,
        `chmod 700 "$d"`,
        `if [ -e "$f" ] && [ ! -f "$f" ]; then`,
        `    echo "$f is not a regular file" >&2`,
        `    exit 2`,
        `fi`,
        `tmp="$d/.authorized_keys.tmp.$$"`,
        `trap 'rm -f "$tmp"' EXIT`,
        `if [ -f "$f" ]; then`,
        `    TABBY_KEY_LINE="$line" awk -v t="$t" -v b="$b" '`,
        `        {`,
        `            print`,
        `            for (i = 1; i < NF; i++) {`,
        `                if ($i == t && $(i + 1) == b) found = 1`,
        `            }`,
        `        }`,
        `        END {`,
        `            if (!found) print ENVIRON["TABBY_KEY_LINE"]`,
        `        }`,
        `    ' "$f" > "$tmp"`,
        `else`,
        `    printf '%s\\n' "$line" > "$tmp"`,
        `fi`,
        `chmod 600 "$tmp"`,
        `mv -f "$tmp" "$f"`,
        `echo ${KEY_OK_MARKER}`,
    ].join('\n') + '\n'
    return wrapRemoteScript(script)
}

export function buildDisableCommand (key: ParsedPublicKey): string {
    const script = [
        `set -e`,
        `umask 077`,
        `d="$HOME/.ssh"`,
        `f="$d/authorized_keys"`,
        `t=${shellQuote(key.type)}`,
        `b=${shellQuote(key.blob)}`,
        `if [ ! -e "$f" ]; then`,
        `    echo ${KEY_OK_MARKER}`,
        `    exit 0`,
        `fi`,
        `if [ ! -f "$f" ]; then`,
        `    echo "$f is not a regular file" >&2`,
        `    exit 2`,
        `fi`,
        `tmp="$d/.authorized_keys.tmp.$$"`,
        `trap 'rm -f "$tmp"' EXIT`,
        `awk -v t="$t" -v b="$b" '`,
        `    {`,
        `        drop = 0`,
        `        for (i = 1; i < NF; i++) {`,
        `            if ($i == t && $(i + 1) == b) drop = 1`,
        `        }`,
        `        if (!drop) print`,
        `    }`,
        `' "$f" > "$tmp"`,
        `chmod 600 "$tmp"`,
        `mv -f "$tmp" "$f"`,
        `echo ${KEY_OK_MARKER}`,
    ].join('\n') + '\n'
    return wrapRemoteScript(script)
}

export function isSuccessOutput (stdout: string): boolean {
    return stdout.split(/\r?\n/).map(line => line.trim()).includes(KEY_OK_MARKER)
}

export function errorMessage (error: unknown): string {
    if (error instanceof Error) {
        return error.message || error.name
    }
    if (typeof error === 'string') {
        return error
    }
    try {
        return JSON.stringify(error) || String(error)
    } catch {
        return String(error)
    }
}

export function expandHome (filePath: string): string {
    if (filePath === '~') {
        return os.homedir()
    }
    if (filePath.startsWith('~/') || filePath.startsWith('~\\')) {
        return path.join(os.homedir(), filePath.slice(2))
    }
    return filePath
}

export function resolveAuthorizedKeyPaths (privateKeyPath: string): { privateKeyPath: string, publicKeyPath: string } {
    const resolvedPrivateKeyPath = expandHome(privateKeyPath)
    return {
        privateKeyPath: resolvedPrivateKeyPath,
        publicKeyPath: `${resolvedPrivateKeyPath}.pub`,
    }
}

export async function loadPublicKeyFile (privateKeyPath: string): Promise<ParsedPublicKey> {
    const { publicKeyPath } = resolveAuthorizedKeyPaths(privateKeyPath)
    const contents = await fs.readFile(publicKeyPath, 'utf8').catch(error => {
        throw new Error(`无法读取本地公钥 ${publicKeyPath}：${errorMessage(error)}`)
    })
    return parseAuthorizedKey(contents)
}
