import * as crypto from 'crypto'
import { Injectable } from '@angular/core'
import * as russh from 'russh'
import { ConfigService } from 'tabby-core'
import { SSHProfile } from '../api'
import { errorMessage } from '../authorizedKeys'
import { PasswordStorageService } from './passwordStorage.service'
import { SSHKnownHostsService } from './sshKnownHosts.service'

export interface SSHExecResult {
    stdout: string
    stderr: string
}

const EXEC_TIMEOUT_MS = 20000

@Injectable({ providedIn: 'root' })
export class SSHExecService {
    constructor (
        private config: ConfigService,
        private passwordStorage: PasswordStorageService,
        private knownHosts: SSHKnownHostsService,
    ) { }

    async exec (profile: SSHProfile, command: string): Promise<SSHExecResult> {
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

        const password = typeof options.password === 'string'
            ? options.password
            : await this.passwordStorage.loadPassword(profile, username)
        if (password == null) {
            throw new Error('该连接没有保存密码，无法用于公钥管理')
        }

        const transport = await russh.SshTransport.newSocket(`${host}:${port}`).catch(error => {
            throw new Error(`无法连接到 ${host}:${port}：${errorMessage(error)}`)
        })

        const hostKeyState: { error: string|null } = { error: null }
        const client = await russh.SSHClient.connect(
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
