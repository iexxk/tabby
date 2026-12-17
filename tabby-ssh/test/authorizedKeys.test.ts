import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import test from 'node:test'
import {
    buildCheckCommand,
    buildDisableCommand,
    buildEnableCommand,
    errorMessage,
    isSuccessOutput,
    KEY_ABSENT_MARKER,
    KEY_OK_MARKER,
    KEY_PRESENT_MARKER,
    parseAuthorizedKey,
    parseCheckResult,
    shellQuote,
} from '../src/authorizedKeys.ts'

const TEST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICytaniLudpBIeRWCgSFmqij1ZAiHjF26uJPttyrQFQs exxk.lx@gmail.com'
const OTHER_KEY = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7otherkey other@host'

const shAvailable = spawnSync('sh', ['-c', 'echo ok'], { encoding: 'utf8' }).status === 0

function decodeScript (command: string): string {
    const match = /^echo '([A-Za-z0-9+/=]+)' \| base64 -d \| sh$/.exec(command)
    assert.ok(match, 'command should wrap the script with base64')
    return Buffer.from(match[1], 'base64').toString('utf8')
}

function runCommand (command: string, home: string) {
    return spawnSync('sh', ['-c', command], {
        encoding: 'utf8',
        env: { ...process.env, HOME: home },
    })
}

test('parseAuthorizedKey parses a public key and normalizes whitespace', () => {
    const key = parseAuthorizedKey(`  ${TEST_KEY.replace(/ /g, '   ')}  `)
    assert.equal(key.type, 'ssh-ed25519')
    assert.equal(key.blob, 'AAAAC3NzaC1lZDI1NTE5AAAAICytaniLudpBIeRWCgSFmqij1ZAiHjF26uJPttyrQFQs')
    assert.equal(key.line, TEST_KEY)
})

test('parseAuthorizedKey rejects malformed keys', () => {
    assert.throws(() => parseAuthorizedKey(''), /公钥格式无效/)
    assert.throws(() => parseAuthorizedKey('ssh-ed25519'), /公钥格式无效/)
    assert.throws(() => parseAuthorizedKey('ssh-ed25519 not-base64! comment'), /公钥格式无效/)
    assert.throws(() => parseAuthorizedKey('ssh->< ed25519 AAAAC3NzaC1lZDI1NTE5'), /公钥格式无效/)
})

test('shellQuote escapes single quotes', () => {
    assert.equal(shellQuote('plain'), `'plain'`)
    assert.equal(shellQuote(`a'b`), `'a'\\''b'`)
})

test('build*Command produce base64-wrapped scripts with expected markers', () => {
    const key = parseAuthorizedKey(TEST_KEY)
    const check = decodeScript(buildCheckCommand(key))
    assert.match(check, /\[ ! -e "\$f" \]/)
    assert.ok(check.includes(KEY_PRESENT_MARKER))
    assert.ok(check.includes(KEY_ABSENT_MARKER))
    assert.ok(check.includes(key.blob))

    const enable = decodeScript(buildEnableCommand(key))
    assert.ok(enable.includes(`line='${TEST_KEY}'`))
    assert.ok(enable.includes('chmod 700 "$d"'))
    assert.ok(enable.includes('chmod 600 "$tmp"'))
    assert.ok(enable.includes('mv -f "$tmp" "$f"'))
    assert.ok(enable.includes(KEY_OK_MARKER))

    const disable = decodeScript(buildDisableCommand(key))
    assert.ok(disable.includes(key.blob))
    assert.ok(disable.includes('mv -f "$tmp" "$f"'))
    assert.ok(disable.includes(KEY_OK_MARKER))
})

test('parseCheckResult and isSuccessOutput detect markers', () => {
    assert.equal(parseCheckResult(`${KEY_PRESENT_MARKER}\n`), true)
    assert.equal(parseCheckResult(`noise\n${KEY_ABSENT_MARKER}`), false)
    assert.throws(() => parseCheckResult('', 'permission denied'), /permission denied/)
    assert.equal(isSuccessOutput(`${KEY_OK_MARKER}\r\n`), true)
    assert.equal(isSuccessOutput(''), false)
    assert.equal(errorMessage(new Error('boom')), 'boom')
    assert.equal(errorMessage('text'), 'text')
})

test('generated scripts enable, check and disable a key idempotently', { skip: !shAvailable }, () => {
    const key = parseAuthorizedKey(TEST_KEY)
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tabby-authorized-keys-'))
    const sshDir = path.join(home, '.ssh')
    const authorizedKeys = path.join(sshDir, 'authorized_keys')
    try {
        let result = runCommand(buildCheckCommand(key), home)
        assert.equal(result.status, 0, result.stderr)
        assert.equal(parseCheckResult(result.stdout), false)

        fs.mkdirSync(sshDir, { recursive: true })
        fs.writeFileSync(authorizedKeys, OTHER_KEY)

        result = runCommand(buildEnableCommand(key), home)
        assert.equal(result.status, 0, result.stderr)
        assert.equal(isSuccessOutput(result.stdout), true)
        let lines = fs.readFileSync(authorizedKeys, 'utf8').trimEnd().split('\n')
        assert.deepEqual(lines, [OTHER_KEY, TEST_KEY])

        result = runCommand(buildEnableCommand(key), home)
        assert.equal(result.status, 0, result.stderr)
        assert.equal(isSuccessOutput(result.stdout), true)
        lines = fs.readFileSync(authorizedKeys, 'utf8').trimEnd().split('\n')
        assert.deepEqual(lines, [OTHER_KEY, TEST_KEY])

        result = runCommand(buildCheckCommand(key), home)
        assert.equal(result.status, 0, result.stderr)
        assert.equal(parseCheckResult(result.stdout), true)

        result = runCommand(buildDisableCommand(key), home)
        assert.equal(result.status, 0, result.stderr)
        assert.equal(isSuccessOutput(result.stdout), true)
        lines = fs.readFileSync(authorizedKeys, 'utf8').trimEnd().split('\n')
        assert.deepEqual(lines, [OTHER_KEY])

        result = runCommand(buildCheckCommand(key), home)
        assert.equal(parseCheckResult(result.stdout), false)
    } finally {
        fs.rmSync(home, { recursive: true, force: true })
    }
})

test('generated scripts report errors for a non-regular authorized_keys', { skip: !shAvailable }, () => {
    const key = parseAuthorizedKey(TEST_KEY)
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tabby-authorized-keys-'))
    fs.mkdirSync(path.join(home, '.ssh', 'authorized_keys'), { recursive: true })
    try {
        for (const command of [buildCheckCommand(key), buildEnableCommand(key), buildDisableCommand(key)]) {
            const result = runCommand(command, home)
            assert.equal(result.status, 2, result.stderr)
            assert.equal(result.stdout.trim(), '')
            assert.match(result.stderr, /not a regular file/)
        }
    } finally {
        fs.rmSync(home, { recursive: true, force: true })
    }
})

test('generated scripts treat a key with options prefix as present', { skip: !shAvailable }, () => {
    const key = parseAuthorizedKey(TEST_KEY)
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tabby-authorized-keys-'))
    const sshDir = path.join(home, '.ssh')
    const authorizedKeys = path.join(sshDir, 'authorized_keys')
    fs.mkdirSync(sshDir, { recursive: true })
    fs.writeFileSync(authorizedKeys, `${OTHER_KEY}\nfrom="10.0.0.1" ${TEST_KEY}\n`)
    try {
        let result = runCommand(buildCheckCommand(key), home)
        assert.equal(result.status, 0, result.stderr)
        assert.equal(parseCheckResult(result.stdout), true)

        result = runCommand(buildDisableCommand(key), home)
        assert.equal(isSuccessOutput(result.stdout), true)
        const lines = fs.readFileSync(authorizedKeys, 'utf8').trimEnd().split('\n')
        assert.deepEqual(lines, [OTHER_KEY])
    } finally {
        fs.rmSync(home, { recursive: true, force: true })
    }
})
