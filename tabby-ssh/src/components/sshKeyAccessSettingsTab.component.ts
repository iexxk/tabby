import { Component, HostBinding } from '@angular/core'
import { BaseComponent, ConfigService, NotificationsService } from 'tabby-core'
import { DEFAULT_PRIVATE_KEY_PATH, errorMessage } from '../authorizedKeys'
import { SSHAuthorizedKeysService, SSHAuthorizedKeysTarget } from '../services/sshAuthorizedKeys.service'

/** @hidden */
@Component({
    selector: 'ssh-key-access-settings-tab',
    templateUrl: './sshKeyAccessSettingsTab.component.pug',
})
export class SSHKeyAccessSettingsTabComponent extends BaseComponent {
    @HostBinding('class.content-box') true

    publicKey = ''
    publicKeyPath = ''
    privateKeyPath = ''
    publicKeyError = ''
    keyPathInput = ''
    defaultKeyPath = DEFAULT_PRIVATE_KEY_PATH
    targets: SSHAuthorizedKeysTarget[] = []
    enabled = new Set<string>()
    busy = new Set<string>()
    errors: Record<string, string> = {}
    syncing = false

    constructor (
        public config: ConfigService,
        private authorizedKeys: SSHAuthorizedKeysService,
        private notifications: NotificationsService,
    ) {
        super()
    }

    async ngOnInit (): Promise<void> {
        await this.refreshKeyInfo()
        await this.refreshTargets()
        this.subscribeUntilDestroyed(this.config.changed$, () => {
            this.refreshKeyInfo().catch(() => undefined)
            this.refreshTargets().catch(() => undefined)
        })
    }

    trackById (_index: number, target: SSHAuthorizedKeysTarget): string {
        return target.id
    }

    async saveKeyPath (): Promise<void> {
        const normalized = this.keyPathInput.trim() || DEFAULT_PRIVATE_KEY_PATH
        const current = String(this.config.store.ssh.authorizedKeys.privateKeyPath ?? '').trim()
        if (current === normalized) {
            await this.refreshKeyInfo()
            return
        }
        this.config.store.ssh.authorizedKeys.privateKeyPath = normalized
        await this.config.save()
    }

    async setEnabled (target: SSHAuthorizedKeysTarget, enabled: boolean): Promise<void> {
        if (this.busy.has(target.id) || this.syncing) {
            return
        }
        const wasEnabled = this.enabled.has(target.id)
        if (wasEnabled === enabled) {
            return
        }
        if (enabled) {
            this.enabled.add(target.id)
        } else {
            this.enabled.delete(target.id)
        }
        this.busy.add(target.id)
        // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
        delete this.errors[target.id]
        try {
            await this.authorizedKeys.setEnabled(target, enabled)
            this.notifications.notice(enabled ? `${target.name}：公钥已启用` : `${target.name}：公钥已禁用`)
        } catch (error) {
            if (wasEnabled) {
                this.enabled.add(target.id)
            } else {
                this.enabled.delete(target.id)
            }
            this.errors[target.id] = errorMessage(error)
            this.notifications.error(`操作失败：${target.name}`, this.errors[target.id])
        } finally {
            this.busy.delete(target.id)
        }
    }

    async syncAll (): Promise<void> {
        if (this.syncing) {
            return
        }
        this.syncing = true
        this.errors = {}
        try {
            await this.refreshTargets()
            const errors = await this.authorizedKeys.sync(this.targets)
            this.errors = errors
            this.syncEnabled()
            const failed = Object.keys(errors).length
            const succeeded = this.targets.length - failed
            if (failed > 0) {
                this.notifications.error(`同步完成：${succeeded} 台成功，${failed} 台失败`)
            } else {
                this.notifications.notice(`同步完成：${succeeded} 台`)
            }
        } catch (error) {
            this.notifications.error('同步失败', errorMessage(error))
        } finally {
            this.syncing = false
        }
    }

    private async refreshKeyInfo (): Promise<void> {
        const configuredPath = String(this.config.store.ssh.authorizedKeys.privateKeyPath ?? '').trim() || DEFAULT_PRIVATE_KEY_PATH
        this.keyPathInput = configuredPath
        const paths = this.authorizedKeys.getKeyPaths()
        this.privateKeyPath = paths.privateKeyPath
        this.publicKeyPath = paths.publicKeyPath
        try {
            this.publicKey = await this.authorizedKeys.getPublicKey()
            this.publicKeyError = ''
        } catch (error) {
            this.publicKey = ''
            this.publicKeyError = errorMessage(error)
        }
    }

    private async refreshTargets (): Promise<void> {
        const targets = await this.authorizedKeys.listTargets()
        this.targets = targets
        this.syncEnabled(targets)
    }

    private syncEnabled (targets = this.targets): void {
        this.enabled = new Set(
            targets
                .filter(target => this.authorizedKeys.isEnabled(target.id))
                .map(target => target.id),
        )
    }
}
