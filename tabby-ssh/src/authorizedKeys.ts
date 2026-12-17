export interface ParsedPublicKey {
    type: string
    blob: string
    line: string
}

export const KEY_PRESENT_MARKER = 'TABBY_KEY_PRESENT'
export const KEY_ABSENT_MARKER = 'TABBY_KEY_ABSENT'
export const KEY_OK_MARKER = 'TABBY_KEY_OK'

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

export function buildCheckCommand (key: ParsedPublicKey): string {
    const script = [
        `d="$HOME/.ssh"`,
        `f="$d/authorized_keys"`,
        `if [ ! -e "$f" ]; then`,
        `    echo ${KEY_ABSENT_MARKER}`,
        `    exit 0`,
        `fi`,
        `if [ ! -f "$f" ]; then`,
        `    echo "$f is not a regular file" >&2`,
        `    exit 2`,
        `fi`,
        `LC_ALL=C awk -v t=${shellQuote(key.type)} -v b=${shellQuote(key.blob)} '`,
        `    {`,
        `        for (i = 1; i < NF; i++) {`,
        `            if ($i == t && $(i + 1) == b) found = 1`,
        `        }`,
        `    }`,
        `    END { exit found ? 0 : 1 }`,
        `' "$f"`,
        `rc=$?`,
        `if [ "$rc" -eq 0 ]; then`,
        `    echo ${KEY_PRESENT_MARKER}`,
        `elif [ "$rc" -eq 1 ]; then`,
        `    echo ${KEY_ABSENT_MARKER}`,
        `else`,
        `    echo "读取 $f 失败 (awk 退出码 $rc)" >&2`,
        `    exit "$rc"`,
        `fi`,
    ].join('\n') + '\n'
    return wrapRemoteScript(script)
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
        `trap - EXIT`,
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
        `trap - EXIT`,
        `echo ${KEY_OK_MARKER}`,
    ].join('\n') + '\n'
    return wrapRemoteScript(script)
}

export function parseCheckResult (stdout: string, stderr = ''): boolean {
    const lines = stdout.split(/\r?\n/).map(line => line.trim())
    if (lines.includes(KEY_PRESENT_MARKER)) {
        return true
    }
    if (lines.includes(KEY_ABSENT_MARKER)) {
        return false
    }
    throw new Error(stderr.trim() || '无法识别服务器的检查结果')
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
