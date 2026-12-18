import * as crypto from 'crypto'
import * as fs from 'fs/promises'
import { Injectable } from '@angular/core'
import * as russh from 'russh'
import { ConfigService } from 'tabby-core'
import { SSHAlgorithmType, SSHProfile } from '../api'
import { supportedAlgorithms } from '../algorithms'
import { DEFAULT_PRIVATE_KEY_PATH, errorMessage, loadPublicKeyFile, resolveAuthorizedKeyPaths } from '../authorizedKeys'
import { PasswordStorageService } from './passwordStorage.service'
import { SSHKnownHostsService } from './sshKnownHosts.service'

export interface SSHExecResult {
    stdout: string
    stderr: string
}

const EXEC_TIMEOUT_MS = 20000
const ENCRYPTED_KEY_ERRORS = [
    'Error: Keys(KeyIsEncrypted)',
    'Error: Keys(SshKey(Ppk(Encrypted)))',
    'Error: Keys(SshKey(Ppk(IncorrectMac)))',
    'Error: Keys(SshKey(Crypto))',
]

@Injectable({ providedIn: 'root' })
export class SSHExecService {
    private probeKeyCache: { path: string, keyPair: Promise<russh.KeyPair> }|null = null

    constructor (
        private config: ConfigService,
        private passwordStorage: PasswordStorageService,
        private knownHosts: SSHKnownHostsService,
    ) { }

    async exec (profile: SSHProfile, command: string): Promise<SSHExecResult> {
        const { rawHost, host, port, username } = this.resolveConnection(profile)
        const options = profile.options
        const password = typeof options.password === 'string'
            ? options.password
            : await this.passwordStorage.loadPassword(profile, username)
        if (password == null) {
            throw new Error('该连接没有保存密码，无法用于公钥管理')
        }

        const client = await this.connect(profile, rawHost, host, port)

        let connection: russh.SSHClient|russh.AuthenticatedSSHClient = client
        try {
            let authenticated: russh.AuthenticatedSSHClient|null = null
            const passwordAuth = await client.authenticateWithPassword(username, password)
            if (passwordAuth instanceof russh.AuthenticatedSSHClient) {
                authenticated = passwordAuth
            } else if (passwordAuth.remainingMethods.includes('keyboard-interactive')) {
                authenticated = await this.authenticateKeyboardInteractive(client, username, password)
            } else {
                const methods = passwordAuth.remainingMethods.join(', ')
                throw new Error(methods ? `密码认证失败（服务器允许的认证方式：${methods}）` : '密码认证失败')
            }
            if (!authenticated) {
                throw new Error('密码认证失败')
            }
            connection = authenticated

            const channel = await connection.activateChannel(await connection.openSessionChannel())
            try {
                return await this.execOnChannel(channel, command)
            } finally {
                await channel.close().catch(() => undefined)
            }
        } finally {
            await connection.disconnect().catch(() => undefined)
        }
    }

    async checkPublicKeyAccess (profile: SSHProfile): Promise<boolean> {
        const { rawHost, host, port, username } = this.resolveConnection(profile)
        const keyPair = await this.loadProbeKey()
        const client = await this.connect(profile, rawHost, host, port)
        let connection: russh.SSHClient|russh.AuthenticatedSSHClient = client
        try {
            const result = await client.authenticateWithKeyPair(username, keyPair, null)
            if (result instanceof russh.AuthenticatedSSHClient) {
                connection = result
                return true
            }
            return false
        } finally {
            await connection.disconnect().catch(() => undefined)
        }
    }

    private resolveConnection (profile: SSHProfile): { rawHost: string, host: string, port: number, username: string } {
        const options = profile.options
        if (options.jumpHost != null || options.proxyCommand != null || options.socksProxyHost != null || options.httpProxyHost != null) {
            throw new Error('暂不支持带跳板机或代理的 SSH 连接')
        }
        const rawHost = options.host || ''
        const host = rawHost.trim()
        const port = options.port ?? 22
        const username = options.user
        if (!host) {
            throw new Error('连接未配置主机地址')
        }
        if (!username) {
            throw new Error('连接未配置用户名')
        }
        return { rawHost, host, port, username }
    }

    private async connect (profile: SSHProfile, rawHost: string, host: string, port: number): Promise<russh.SSHClient> {
        const options = profile.options
        const transport = await russh.SshTransport.newSocket(`${host}:${port}`).catch(error => {
            throw new Error(`无法连接到 ${host}:${port}：${errorMessage(error)}`)
        })

        const hostKeyState: { error: string|null } = { error: null }
        return russh.SSHClient.connect(
            transport,
            async key => {
                if (!this.config.store.ssh.verifyHostKeys) {
                    return true
                }
                const selector = {
                    host: rawHost,
                    port,
                    type: key.algorithm(),
                }
                const digest = crypto.createHash('sha256').update(key.bytes()).digest('base64')
                const knownHost = this.knownHosts.getFor(selector)
                if (knownHost && knownHost.digest === digest) {
                    return true
                }
                hostKeyState.error = knownHost
                    ? `主机密钥与已保存记录不一致（${key.fingerprint()}）`
                    : `主机密钥尚未在本机验证（${key.fingerprint()}），请先手动连接一次并接受`
                return false
            },
            {
                preferred: {
                    ciphers: this.supportedAlgorithms(options.algorithms, SSHAlgorithmType.CIPHER),
                    kex: this.supportedAlgorithms(options.algorithms, SSHAlgorithmType.KEX),
                    mac: this.supportedAlgorithms(options.algorithms, SSHAlgorithmType.HMAC),
                    key: this.supportedAlgorithms(options.algorithms, SSHAlgorithmType.HOSTKEY),
                    compression: this.supportedAlgorithms(options.algorithms, SSHAlgorithmType.COMPRESSION),
                },
                connectionTimeoutSeconds: options.readyTimeout
                    ? Math.max(1, Math.round(options.readyTimeout / 1000))
                    : 10,
            },
        ).catch(error => {
            if (hostKeyState.error) {
                throw new Error(hostKeyState.error)
            }
            throw new Error(`SSH 连接失败（${host}:${port}）：${errorMessage(error)}`)
        })
    }

    private loadProbeKey (): Promise<russh.KeyPair> {
        const configuredPath = String(this.config.store.ssh.authorizedKeys.privateKeyPath ?? '').trim() || DEFAULT_PRIVATE_KEY_PATH
        const { privateKeyPath } = resolveAuthorizedKeyPaths(configuredPath)
        if (this.probeKeyCache?.path === privateKeyPath) {
            return this.probeKeyCache.keyPair
        }
        const keyPair = this.readProbeKey(privateKeyPath).catch(error => {
            if (this.probeKeyCache?.path === privateKeyPath) {
                this.probeKeyCache = null
            }
            throw error
        })
        this.probeKeyCache = { path: privateKeyPath, keyPair }
        return keyPair
    }

    private async readProbeKey (privateKeyPath: string): Promise<russh.KeyPair> {
        const contents = await fs.readFile(privateKeyPath, 'utf8').catch(error => {
            throw new Error(`无法读取本地私钥 ${privateKeyPath}：${errorMessage(error)}`)
        })
        const keyHash = crypto.createHash('sha512').update(contents).digest('hex')
        const normalized = contents.replaceAll('EC PRIVATE KEY', 'PRIVATE KEY')
        const keyPair = await russh.KeyPair.parse(normalized).catch(async error => {
            if (!ENCRYPTED_KEY_ERRORS.includes(String(error))) {
                throw new Error(`无法读取本地私钥 ${privateKeyPath}：${errorMessage(error)}`)
            }
            const passphrase = await this.passwordStorage.loadPrivateKeyPassword(keyHash).catch(() => null)
            if (passphrase == null) {
                throw new Error(`本地私钥 ${privateKeyPath} 已加密，且没有保存私钥密码`)
            }
            return russh.KeyPair.parse(normalized, passphrase).catch(retryError => {
                throw new Error(`无法读取本地私钥 ${privateKeyPath}：${errorMessage(retryError)}`)
            })
        })
        await this.verifyProbeKeyMatchesPublicKey(keyPair, privateKeyPath)
        return keyPair
    }

    private async verifyProbeKeyMatchesPublicKey (keyPair: russh.KeyPair, privateKeyPath: string): Promise<void> {
        const inner = (keyPair as unknown as { inner?: { publicKey?: () => russh.SshPublicKey } }).inner
        const publicKey = inner?.publicKey?.()
        if (!publicKey) {
            return
        }
        const configured = await loadPublicKeyFile(privateKeyPath)
        if (publicKey.algorithm() !== configured.type || publicKey.base64() !== configured.blob) {
            const { publicKeyPath } = resolveAuthorizedKeyPaths(privateKeyPath)
            throw new Error(`本地私钥 ${privateKeyPath} 与公钥文件 ${publicKeyPath} 不匹配`)
        }
    }

    private supportedAlgorithms (algorithms: Record<SSHAlgorithmType, string[]>, type: SSHAlgorithmType): string[] {
        return algorithms[type].filter(x => supportedAlgorithms[type].includes(x))
    }

    private async authenticateKeyboardInteractive (client: russh.SSHClient, username: string, password: string): Promise<russh.AuthenticatedSSHClient|null> {
        let state: russh.KeyboardInteractiveAuthenticationState|russh.AuthenticatedSSHClient = await client.startKeyboardInteractiveAuthentication(username)
        for (let round = 0; round < 10; round++) {
            if (state instanceof russh.AuthenticatedSSHClient) {
                return state
            }
            if (state.state === 'failure') {
                return null
            }
            const prompts = state.prompts()
            const responses = prompts.map(prompt => {
                const text = prompt.prompt.toLowerCase()
                return !prompt.echo && (text.includes('password') || text.includes('密码')) ? password : ''
            })
            state = await client.continueKeyboardInteractiveAuthentication(responses)
        }
        return null
    }

    private execOnChannel (channel: russh.Channel, command: string): Promise<SSHExecResult> {
        return new Promise((resolve, reject) => {
            const stdoutChunks: Uint8Array[] = []
            const stderrChunks: Uint8Array[] = []
            const subscriptions: { unsubscribe: () => void }[] = []
            let settled = false
            let timer: ReturnType<typeof setTimeout>|null = null

            const cleanup = () => {
                if (timer !== null) {
                    clearTimeout(timer)
                    timer = null
                }
                for (const subscription of subscriptions) {
                    subscription.unsubscribe()
                }
            }
            const finish = (error?: Error) => {
                if (settled) {
                    return
                }
                settled = true
                cleanup()
                if (error) {
                    reject(error)
                    return
                }
                resolve({
                    stdout: Buffer.concat(stdoutChunks).toString('utf8'),
                    stderr: Buffer.concat(stderrChunks).toString('utf8'),
                })
            }
            const track = (subscription: { unsubscribe: () => void }) => {
                subscriptions.push(subscription)
                if (settled) {
                    subscription.unsubscribe()
                }
            }

            timer = setTimeout(() => finish(new Error('执行远程命令超时')), EXEC_TIMEOUT_MS)
            track(channel.data$.subscribe(chunk => stdoutChunks.push(chunk)))
            track(channel.extendedData$.subscribe(([type, chunk]) => {
                if (type === 1) {
                    stderrChunks.push(chunk)
                }
            }))
            track(channel.eof$.subscribe(() => finish()))
            track(channel.closed$.subscribe(() => finish()))
            channel.requestExec(command).catch(error => {
                finish(new Error(`无法在服务器上执行命令：${errorMessage(error)}`))
            })
        })
    }
}
